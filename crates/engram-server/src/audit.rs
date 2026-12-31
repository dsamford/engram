//! The server's audit trail (security milestone §5.1): one audit thread owning
//! the chain, a bounded channel to it, and the exporters downstream of it.
//!
//! **The actor never waits on audit unless it must.** A session event is
//! LAZY: it is offered to the channel and, if the channel is full, dropped
//! and counted — an engine worker is never parked on audit, because parking a
//! worker stalls every session pinned to it. An event whose loss would let an
//! actor outrun its own record (a refused handshake, and from step 7 every
//! authentication failure, denial and DDL) is DURABLE: the caller — a
//! connection's own thread, never an engine worker — waits until the record
//! is fsynced, or until a deadline, after which the caller refuses. The one
//! engine-worker wait is an administrative statement's, for a record the
//! trail has already taken — never for room in a full one — before the change
//! it describes ([`AuditHandle::await_durable`]).
//!
//! **One fsync per batch.** The thread drains everything queued, appends it,
//! and syncs once: N audited events cost one fsync, not N.
//!
//! **A flood fills its own share, never another tenant's** (remediation plan
//! M28, gate G5). Two things once let anyone who could reach the port refuse
//! every tenant: each failed or throttled login, refused handshake and
//! denial was a durable record of its own, and they all went into one
//! bounded channel whose full state refused everybody.
//!
//! - **A refusal a client can repeat is counted, not taken each time.** Per
//!   kind of refusal, filing realm and source — the peer before
//!   authentication, by its address and an IPv6 peer by its /64, with the
//!   principal it claimed, and the principal after — the first of an
//!   interval ([`REPEAT_INTERVAL_MS`]) is
//!   a record of its own, durable before its reply as every refusal was; the
//!   rest are counted, and the count goes on the record as one record when
//!   the interval ends, the trail stops or a subject is erased — before the
//!   erasure, under the pseudonyms it unlinks. None is counted until the trail
//!   has taken its interval's first, nor behind a first it then could not
//!   make durable, nor while the trail refuses records. A
//!   crash loses the count of the interval it falls in, never a first. One
//!   actor's refusals naming realm after realm, and one source's claiming
//!   principal after principal, are counted apart under a few of them and
//!   together past those, and each share tracks its refusals within an
//!   allowance of its own.
//! - **The channel is shared out.** A record a session makes is charged to
//!   its session's share — its realm's once it is authenticated, before
//!   that its peer's part ([`SourcePeer`]) of its source group's part of the
//!   share every unauthenticated peer takes together ([`SourceGroup`]) —
//!   never to a realm a statement names. At each level a share may hold at
//!   most the room there divided by one more than the number of shares
//!   holding records, and one already holding records leaves as much free
//!   again, so one alone holds half of it at most; a group's peers share the
//!   group's part as it is when every group holds records. A record that may
//!   be dropped takes only room no refusal needs. A share at its bound
//!   refuses its own records: the trail stays available to everyone else —
//!   before authentication, to every other peer, and to every source outside
//!   a group that many peers fill — and only a trail that cannot write, or
//!   that has stopped, refuses all of them.
//! - **A share arriving has a place of its own** (L-1179). The free room
//!   the shares holding records leave is about the queue divided by one more
//!   than they are: at 1,000 tenants each keeping 64 records waiting, some
//!   four records a pass, and every share arriving in that pass past those
//!   four was refused. So besides the queue the channel keeps a place for
//!   each tenant the server serves, counted as the server counts them
//!   ([`AuditHandle::reserve_for`]), and a few for the shares that are no
//!   tenant's ([`SPARE_PLACES`]). A share's first record that a caller waits
//!   on takes a place, and only its records past that one are shared out in
//!   the queue: however many shares hold records, and however many arrive in
//!   one pass, a share arriving is never refused while its tenants are no
//!   more than the places — whatever a refused record retrying every
//!   millisecond takes, it takes from the queue, never a place. The channel
//!   grows with the tenants served, so one onboarded by statement has its
//!   place from its first record.
//!
//! **Export is downstream and never authoritative.** JSON Lines are written
//! after the batch is durable, from a durable cursor, so a restart resumes
//! where it stopped (at least once), and the file is forced to the disk
//! before the cursor is. Syslog runs on its own thread with a bounded
//! backlog, and its cursor moves only past what stood two seconds with the
//! collector; an outage there never blocks the chain or a reply, and
//! every line carries `seq` and the chain hash, so the collector can see a
//! gap for itself. A record a target was not sent is not rotated away, up to
//! a bound of the chain (ledger L-2766): past it the oldest go, named on the
//! chain, but never one a legal hold keeps. An outage past `export_outage_secs` is on the chain
//! itself (remediation plan M34): a record as it passes the threshold, and
//! one as its target delivers again.
//!
//! **A dropped lazy event is a gap the chain shows** (remediation plan
//! M34). It takes no sequence number, so the first record the trail writes
//! after a loss reports it — how many, and since which record — and a loss
//! nothing else would carry is reported on a record of its own. So is a
//! record `fail_open` lets its caller go on without, and one offered as the
//! trail stops, too late for its last batch.

use std::collections::{BTreeMap, BTreeSet};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicU8, AtomicUsize, Ordering};
use std::sync::mpsc::{Receiver, RecvTimeoutError, Sender, TrySendError, channel};
use std::sync::{Arc, Weak};
use std::time::Duration;

use engram_audit::{
    Actor, AuditCipher, AuditError, AuditEvent, AuditLog, BeaconCheck, ChainReport,
    EventClass, FileBeacons, KeyRingCipher, Retention, Rotation, SubjectExport, SubjectRoll, Subjects, SubjectsAtLimit, TableIndex,
    json_line, open_entry, stored_bytes, syslog_frame, verify_chain,
};
use engram_log::WalTail;
use engram_authz::SYSTEM_REALM;
use engram_bolt::{AuditShare, Charge, Repeats, SOURCE_GROUPS, SourceGroup, SourcePeer, source_prefix};
use engram_crypto::{KeyRing, KeyRingConfig, KeyRng, KeyTable, SystemKeyRng};
use engram_crypto::keyring::{KeyEvent, KeyEvents};
use engram_key::Realm;
use engram_keystore::{
    CreateOptions, FileKeyTable, Keystore, Recovery, SecretRef, UnlockSource,
};

use crate::command_line::{Takes, arguments_taken};
use crate::config::{
    AuditPlace, AuditSettings, ConfigError, ExportSubjects, ExportTarget, FullPolicy, KeyCustodian, KeySettings,
    Profile, Reference, SecurityConfig, UnlockSetting,
};

/// Process-wide audit counters.
pub mod counters {
    use std::sync::atomic::AtomicU64;

    /// Records made durable.
    pub static RECORDS: AtomicU64 = AtomicU64::new(0);
    /// Lazy events dropped: the channel was full, or the trail stopped
    /// before it took them.
    pub static LAZY_DROPPED: AtomicU64 = AtomicU64::new(0);
    /// Durable events that could not be recorded before their deadline.
    pub static DURABLE_REFUSED: AtomicU64 = AtomicU64::new(0);
    /// Syslog lines given up: still owed to a collector that did not come
    /// back within a bound of their trail's stop. The cursor stands before
    /// them, so the next start sends them from the chain.
    pub static EXPORT_DROPPED: AtomicU64 = AtomicU64::new(0);
    /// Records refused because their share of the channel was full — each a
    /// refusal of its own share's, never of anyone else's.
    pub static SHARE_REFUSED: AtomicU64 = AtomicU64::new(0);
    /// Of those, the records of the share every unauthenticated peer takes:
    /// refused at the share, at a source group's part of it, or at a peer's
    /// (ledger L-2134).
    pub static SHARE_REFUSED_UNAUTHENTICATED: AtomicU64 = AtomicU64::new(0);
    /// Of those, the records of a tenant's realm's share (ledger L-2134).
    pub static SHARE_REFUSED_REALM: AtomicU64 = AtomicU64::new(0);
    /// Of those, the records of the system realm's share, which
    /// administrators and the server's own keys are charged to (ledger
    /// L-2134).
    pub static SHARE_REFUSED_SYSTEM: AtomicU64 = AtomicU64::new(0);
    /// Repeated refusals counted into their interval's record rather than
    /// taken on their own.
    pub static REPEATS_COUNTED: AtomicU64 = AtomicU64::new(0);
    /// Batches the audit thread appended and synced. Each is one fsync of
    /// the chain however many records it holds (security plan P6), so the
    /// records made durable over the batches is what an fsync is shared by.
    pub static BATCHES: AtomicU64 = AtomicU64::new(0);
    /// Beacons the audit thread published, each one fsync of the beacons
    /// file beside the batches' fsyncs of the chain: the batch that reaches
    /// `beacon_every` records publishes one before its replies go out, and
    /// the clock, a rotation and the stop publish one outside any batch.
    pub static BEACONS: AtomicU64 = AtomicU64::new(0);
    /// Export outages that lasted past `export_outage_secs`, each counted
    /// once, as it passed (remediation plan M34).
    pub static EXPORT_OUTAGES: AtomicU64 = AtomicU64::new(0);
    /// Export targets out past `export_outage_secs` now — a gauge, not a
    /// count: up as an outage passes its threshold, down as its target
    /// delivers again or its trail stops.
    pub static EXPORTS_OUT: AtomicU64 = AtomicU64::new(0);
    /// Records rotated away that an export target was not sent, counted once
    /// for each target (ledger L-2766).
    pub static EXPORT_LOST: AtomicU64 = AtomicU64::new(0);
    /// Bytes of the chain kept past their retention with a target waiting
    /// for them, as the last rotation left them: a gauge.
    pub static EXPORT_UNSENT_BYTES: AtomicU64 = AtomicU64::new(0);
    /// The bound on those: a gauge.
    pub static EXPORT_UNSENT_MAX_BYTES: AtomicU64 = AtomicU64::new(0);
    /// Microseconds the audit thread spent in its passes' syncs: the chain's
    /// fsync, and the beacon's when one was due. Every record a pass answers
    /// waits on its sync (ledger L-2552).
    pub static SYNC_MICROS: AtomicU64 = AtomicU64::new(0);
    /// The longest single pass's sync, in microseconds: a gauge.
    pub static SYNC_MAX_MICROS: AtomicU64 = AtomicU64::new(0);
    /// Passes' syncs of [`crate::SLOW_PAUSE_MICROS`] or more.
    pub static SLOW_SYNCS: AtomicU64 = AtomicU64::new(0);
    /// The longest a beacon took to publish, its write and its fsync on the
    /// beacons' own filesystem, in microseconds: a gauge. A beacon a pass's
    /// sync publishes is answered before, so its records wait on it.
    pub static BEACON_MAX_MICROS: AtomicU64 = AtomicU64::new(0);
    /// Beacon publishes of [`crate::SLOW_PAUSE_MICROS`] or more.
    pub static SLOW_BEACONS: AtomicU64 = AtomicU64::new(0);
    /// The longest the audit thread spent in each step of its work, in
    /// microseconds, by [`super::TIMED_STEPS`]: gauges.
    pub static STEP_MAX_MICROS: [AtomicU64; super::TIMED_STEPS.len()] =
        [const { AtomicU64::new(0) }; super::TIMED_STEPS.len()];
    /// The longest a record somebody waited on took from its offer to its
    /// answer, in microseconds: a gauge.
    pub static ANSWERED_AGE_MAX_MICROS: AtomicU64 = AtomicU64::new(0);
    /// Times the audit thread put its own files off — the export, the
    /// subject table or the rest of its parties files, the rotation — to
    /// take a record that was waiting.
    pub static FILES_PUT_OFF: AtomicU64 = AtomicU64::new(0);
    /// Times it wrote one step of them with a record waiting, as they had
    /// been put off for [`super::FILES_PUT_OFF_AT_MOST_MS`] already, before
    /// it served the record.
    pub static FILES_OVERDUE: AtomicU64 = AtomicU64::new(0);
    /// Rotations made with a record waiting, as they were
    /// [`super::ROTATION_LATE_AT_MOST_INTERVALS`] rotation interval late
    /// already (ledger L-2552).
    pub static ROTATIONS_FORCED: AtomicU64 = AtomicU64::new(0);
}

/// The steps of the audit thread's work it times, in its order: taking what
/// its channel holds, sealing and appending it, the sync, the answers, the
/// names a pass minted, the clock's beacon, and its own files. The longest
/// each took is a gauge ([`counters::STEP_MAX_MICROS`]).
pub const TIMED_STEPS: [&str; 9] = ["take", "seal", "sync", "answer", "names", "beacon", "export", "table", "rotation"];

/// What the audit thread is doing, as the audit-release thread reads it to
/// name what a late record waited behind ([`Answered::step`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum TrailStep {
    /// Waiting for a record.
    Waiting,
    /// Taking what the channel holds: a pass's start.
    Take,
    /// Appending a pass's records, each pseudonymised and sealed.
    Seal,
    /// The chain's fsync, and a beacon's when one is due.
    Sync,
    /// Answering a pass's records.
    Answer,
    /// Appending the identities a pass minted to the subject table.
    Names,
    /// The clock's beacon.
    Beacon,
    /// Writing the export targets and their cursors.
    Export,
    /// Writing the subject table: its segments, its index and its parties.
    Table,
    /// Dropping what is past its retention.
    Rotation,
}

impl TrailStep {
    /// Every step, in the order of their numbers.
    const ALL: [TrailStep; 10] = [
        TrailStep::Waiting,
        TrailStep::Take,
        TrailStep::Seal,
        TrailStep::Sync,
        TrailStep::Answer,
        TrailStep::Names,
        TrailStep::Beacon,
        TrailStep::Export,
        TrailStep::Table,
        TrailStep::Rotation,
    ];

    /// Its name: `waiting`, or one of [`TIMED_STEPS`].
    pub(crate) fn name(self) -> &'static str {
        match self.timed() {
            Some(i) => TIMED_STEPS[i],
            None => "waiting",
        }
    }

    /// Its place in [`TIMED_STEPS`]; `None` for waiting, which is not timed.
    fn timed(self) -> Option<usize> {
        (self as usize).checked_sub(1)
    }

    /// The step numbered `n`.
    fn numbered(n: u64) -> TrailStep {
        usize::try_from(n)
            .ok()
            .and_then(|n| TrailStep::ALL.get(n).copied())
            .unwrap_or(TrailStep::Waiting)
    }
}

/// How long the audit thread puts its own files off while records wait: the
/// interval its parties files are written at, five seconds, so a change of
/// them waits for the disk no longer than a party's routine write already
/// does. Past it the files go on one step a pass, each pass serving the
/// records waiting first (ledger L-2552). The identities a pass mints are
/// written after its answers whatever waits, and are never put off.
pub const FILES_PUT_OFF_AT_MOST_MS: u64 = PARTIES_WRITTEN_EVERY_MS;

/// The steps of the trail's own files, in their order: each run resumes at
/// the step the last stopped before.
const FILE_STEPS: [TrailStep; 3] = [TrailStep::Export, TrailStep::Table, TrailStep::Rotation];

/// How many rotation intervals (`[audit] rotation_interval_secs`) a rotation
/// may be put off past when it was due while records wait, before it is made
/// whatever waits (ledger L-2552). A rotation drops what is past its
/// retention, so one put off this long leaves the chain at most this many
/// intervals' more records past their retention than one made on time; and
/// its rewrite copies the records retained, as one made on time does, so it
/// takes a rotation's own time. A client that keeps records coming can hold
/// the chain past its retention by no more than this, at the cost of the
/// connections whose records wait out one rotation.
pub const ROTATION_LATE_AT_MOST_INTERVALS: u64 = 1;

/// Whether a rotation is late past [`ROTATION_LATE_AT_MOST_INTERVALS`]: due
/// one interval after the `last` (or, before any, at the trail's start), and
/// not made for that many intervals more by `now_ms`.
fn rotation_late(last: Option<u64>, started_ms: u64, now_ms: u64, every_ms: u64) -> bool {
    let due_ms = last.map_or(started_ms, |at| at.saturating_add(every_ms));
    now_ms >= due_ms.saturating_add(every_ms.saturating_mul(ROTATION_LATE_AT_MOST_INTERVALS))
}

/// What the audit subject table was sealed to under the audit key while it
/// was written whole, as `subjects.tbl` in the trail's directory: whoever
/// holds the key opens the table with it, as a start does, and moves it into
/// segments ([`SEGMENT_BINDING`]).
pub const SUBJECTS_BINDING: &[u8] = b"engram-audit-subjects-v1";

/// The subject table's parties (remediation plan M31) as an earlier build
/// wrote them, every realm's together, sealed apart from its subjects,
/// beside them in the trail's directory: a start that finds them writes
/// each realm's into a file of its own ([`PARTY_DIR`]; L-1737) before it
/// serves, and removes them.
const PARTIES_FILE: &str = "parties.tbl";
/// What the subject table's parties written together, `parties.tbl`, are
/// sealed to under the audit key, as [`SUBJECTS_BINDING`] is for its
/// subjects written whole.
pub const PARTIES_BINDING: &[u8] = b"engram-audit-parties-v1";

/// The erasures the subject table on disk may not hold yet, beside it in the
/// trail's directory (the owner's decision of 2026-10-17): the first record
/// a pass that erases may write, on disk before anything is erased, and
/// gone once the table holds the erasures. A start that finds it finishes
/// them ([`finish_erasures`]).
const ERASURES_FILE: &str = "erasures.pending";
/// What the note of erasures to finish, `erasures.pending`, is sealed to
/// under the audit key, as an earlier build wrote it: the sequence number the
/// pass that erased began at, alone.
const ERASURES_BINDING: &[u8] = b"engram-audit-erasures-pending-v1";
/// What the note is sealed to as this build writes it ([`encode_note`]): the
/// sequence number the pass that erased began at, then each approved erasure
/// it made — its request, the subject and its issuer — so a start finishes
/// such an erasure in full, which the chain's records, naming pseudonyms
/// alone, cannot tell it (L-1798).
const ERASURES_BINDING_V2: &[u8] = b"engram-audit-erasures-pending-v2";

/// An approved erasure the note of erasures to finish names (L-1798): what a
/// start erases again, wherever the subject is still linked, before it
/// records the erasure made for its request.
#[derive(Debug, Clone, PartialEq, Eq)]
struct NotedErasure {
    request: String,
    issuer: String,
    subject: String,
    /// When the erasure was made, by the trail's clock: what the record that
    /// it was made for its request is looked for from.
    at_ms: u64,
}

/// The note's plain text, sealed under [`ERASURES_BINDING_V2`]: where the
/// pass that erased began, a count, and each approved erasure as three
/// length-prefixed strings and when it was made.
fn encode_note(from: u64, noted: &[NotedErasure]) -> Vec<u8> {
    let mut out = Vec::with_capacity(12 + noted.len() * 64);
    out.extend_from_slice(&from.to_be_bytes());
    out.extend_from_slice(&(noted.len() as u32).to_be_bytes());
    for n in noted {
        for s in [&n.request, &n.issuer, &n.subject] {
            out.extend_from_slice(&(s.len() as u32).to_be_bytes());
            out.extend_from_slice(s.as_bytes());
        }
        out.extend_from_slice(&n.at_ms.to_be_bytes());
    }
    out
}

/// What [`encode_note`] wrote, or `None` for anything else.
fn decode_note(b: &[u8]) -> Option<(u64, Vec<NotedErasure>)> {
    let mut at = 0usize;
    let mut take = |n: usize| -> Option<&[u8]> {
        let s = b.get(at..at.checked_add(n)?)?;
        at += n;
        Some(s)
    };
    let from = u64::from_be_bytes(take(8)?.try_into().ok()?);
    let count = u32::from_be_bytes(take(4)?.try_into().ok()?);
    let mut noted = Vec::new();
    for _ in 0..count {
        let mut text = || -> Option<String> {
            let len = u32::from_be_bytes(take(4)?.try_into().ok()?) as usize;
            String::from_utf8(take(len)?.to_vec()).ok()
        };
        let (request, issuer, subject) = (text()?, text()?, text()?);
        let at_ms = u64::from_be_bytes(take(8)?.try_into().ok()?);
        noted.push(NotedErasure {
            request,
            issuer,
            subject,
            at_ms,
        });
    }
    (at == b.len()).then_some((from, noted))
}

/// The note `sealed` opened under the audit key: as this build seals it, or
/// as an earlier build did, naming no approved erasure. `None` for one that
/// opens under neither.
fn open_note(cipher: &dyn AuditCipher, sealed: &[u8]) -> Option<(u64, Vec<NotedErasure>)> {
    if let Ok(plain) = cipher.open(sealed, ERASURES_BINDING_V2) {
        return decode_note(&plain);
    }
    let plain = cipher.open(sealed, ERASURES_BINDING).ok()?;
    <[u8; 8]>::try_from(plain.as_slice()).ok().map(|b| (u64::from_be_bytes(b), Vec::new()))
}

/// How long the subject table's parties wait, at most, to be written once
/// they have changed. A party is minted by what a client sends before it
/// logs on — every connection from an address not seen before names one —
/// and the table was written whole on every pass of the one thread every
/// tenant's records wait on. The parties are written apart from the subjects,
/// each realm's that changed in a file of its own ([`PARTY_DIR`]), at once
/// when nothing was written for this long, and otherwise at most this often
/// and at the stop, however fast a flood mints them. A crash loses what was
/// minted since: those records' pseudonyms do not resolve. The subjects and
/// the keys, and an erasure, are written on the pass that changed them.
const PARTIES_WRITTEN_EVERY_MS: u64 = 5_000;

/// The most realms' parties' files a pass writes once they are due, and the
/// most bytes of them (L-1737): every tenant's realm keeps a file of its
/// own, written as its parties change, and a pass that found every one of
/// 10,000 tenants' changed would write them all, each a write and a sync,
/// on the one thread every tenant's records wait on. The rest wait for the
/// passes after, the one that changed first first, and the stop writes
/// whatever is left. An erasure's are written at once, whatever these say.
const PARTY_FILES_A_PASS: usize = 32;
const PARTY_BYTES_A_PASS: usize = 4 << 20;

/// How long a refusal's repetitions are counted into one record (remediation
/// plan M28): the first of an interval is a record of its own, and the rest
/// are one record when it ends. A minute, as the rate limiter's refusals are
/// counted.
pub const REPEAT_INTERVAL_MS: u64 = 60_000;

/// Repeated refusals tracked at once for the peers not yet logged on, in
/// all — [`GROUP_REPEATS_TRACKED`] for the peers of each source group. Past
/// a group's allowance a refusal from a source not yet tracked is a record
/// of its own, as every refusal once was — its share's bound still holds —
/// so the tracking is bounded however many sources a flood has.
const REPEATS_TRACKED: usize = 4_096;

/// The repeated refusals tracked at once for the peers of one source group:
/// the unauthenticated peers' allowance shared out by group, so the sources
/// of one group can use up the counting of no other.
const GROUP_REPEATS_TRACKED: usize = REPEATS_TRACKED / engram_bolt::SOURCE_GROUPS as usize;

/// The repeated refusals tracked at once for the sessions of one realm's
/// share: an allowance of its own, so no other share — the unauthenticated
/// peers' above all — can use up the counting a tenant's refusals need. A
/// realm's share is a realm some principal acts in, so the policy bounds how
/// many there are.
const REALM_REPEATS_TRACKED: usize = 256;

/// The realms one actor's repetitions of one refusal are counted apart under
/// in an interval, besides its session's own. A refusal naming yet another
/// realm is counted with the rest of its kind, and the count filed under the
/// system realm: a statement may name any realm, so keyed on the realm named
/// alone, every refusal naming a new one was its interval's first, a record
/// of its own, and counting stopped nothing.
const REALMS_COUNTED_APART: usize = 4;

/// The principals one source's repetitions of one refusal before it logs on
/// are counted apart under in an interval (remediation plan M31). A guess at
/// yet another is counted with the rest of its kind from that source: the
/// claim is the client's to choose, so keyed on it alone, a guess naming a
/// new account each time was its interval's first, a record of its own, and
/// one source could use up its group's tracking ([`GROUP_REPEATS_TRACKED`]).
const CLAIMS_COUNTED_APART: usize = 4;

/// The longest resource a counted denial keeps of the latest it counts. The
/// interval's first carries its resource in full; a counted record carrying a
/// resource of the client's choosing for every source it counts would let a
/// flood of long names choose the trail's memory.
const COUNTED_RESOURCE_BYTES: usize = 256;

const SHARDS: usize = 16;

struct Msg {
    at_ms: u64,
    realm: Realm,
    actor: Option<(Realm, String, String)>,
    connection: Option<u64>,
    event: AuditEvent,
    /// The share of the channel it holds, released once it is durable;
    /// `None` for the server's own records, which no client causes.
    share: Option<AuditShare>,
    /// The claim of an interval's first on the tally it starts, given up
    /// if the trail answers it with an error: none is counted behind a
    /// first that never became durable. Boxed: only a repeated refusal's
    /// first carries one, and every record crosses the channel.
    claim: Option<Box<Pending>>,
    done: Option<Answer>,
    /// What comes of the act it is written before, where its caller waits to
    /// go on to one ([`crate::unmade`]).
    act: Option<Arc<crate::unmade::Act>>,
    /// When it was offered, in monotonic microseconds: how long a record a
    /// caller waits on took to answer is counted from it (ledger L-2552).
    offered_us: u64,
}

/// A key record the ring's listener tells ([`KeysOnTheTrail`]), as it is held
/// aside for the trail's next pass or sent to wake it: what the record names,
/// and nothing the trail's thread cannot make from it (L-1136). The message
/// the trail writes, its event and the op's string among it, is made on the
/// trail's thread as its pass takes the record ([`KeyRecord::into_msg`]), so
/// telling one on the statement's thread allocates nothing, and holding it
/// aside moves these few words rather than a whole [`Msg`]. Timed step by
/// step on the benchmark machine, making the event's string and moving the message
/// into the aside were about a third of a record's telling.
#[derive(Clone, Copy, Debug)]
struct KeyRecord {
    at_ms: u64,
    /// `create` or `unwrap`.
    op: &'static str,
    id: engram_crypto::KeyId,
    /// The realm it is filed under: the key's, or the system realm for the
    /// server's own keys.
    realm: Realm,
    connection: Option<u64>,
    /// The share of the channel it holds, while the trail shares it out.
    share: Option<AuditShare>,
}

impl KeyRecord {
    /// The message the trail writes for it, made on the trail's thread.
    fn into_msg(self) -> Msg {
        Msg {
            at_ms: self.at_ms,
            realm: self.realm,
            actor: None,
            connection: self.connection,
            event: AuditEvent::ring_key(self.op, self.id),
            share: self.share,
            claim: None,
            done: None,
            act: None,
            offered_us: crate::mono_micros(),
        }
    }
}

/// Where a record's caller is told whether it is durable.
type Answer = Sender<Result<u64, String>>;

fn lock<T>(m: &std::sync::Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

/// A record of `share` refused at its share of the channel: counted, and
/// counted by the share that refused it (ledger L-2134). Under a loaded server's
/// full load 213 of about 549 lazy events were dropped at a share, one
/// realm carrying the whole load, and nothing said whose share it was.
fn refused_at(share: AuditShare) {
    counters::SHARE_REFUSED.fetch_add(1, Ordering::Relaxed);
    let by = match share {
        AuditShare::Unauthenticated(..) => &counters::SHARE_REFUSED_UNAUTHENTICATED,
        AuditShare::Realm(r) if r == engram_authz::model::SYSTEM_REALM => &counters::SHARE_REFUSED_SYSTEM,
        AuditShare::Realm(_) => &counters::SHARE_REFUSED_REALM,
    };
    by.fetch_add(1, Ordering::Relaxed);
}

/// Whether a member of a share-out may take one more record (remediation
/// plan M28): one holding `held` of `room`, where `holders` members hold
/// records — itself among them unless `held` is 0 — and `total` between
/// them.
///
/// A member may hold at most `room` divided by one more than the members:
/// half of it alone. One already holding records leaves that much free
/// besides, for whoever arrives next, so a member arriving always finds
/// room however the others arrived before it. A droppable record — `lazy` —
/// takes room only while its member, and all of them, hold less than half
/// what they may, and never the last of it: a record its member's caller
/// waits for must still fit beside it. So records nothing waits for never
/// take the room a refusal needs to be on the record. Where a member may
/// hold one record, "less than half" let the first droppable record take
/// that one: a connection's opening took it, and the connection's own LOGON
/// then found no room for the failure it might have to record until the
/// trail had made the opening durable (L-1936).
fn fits(held: usize, total: usize, holders: usize, room: usize, lazy: bool) -> bool {
    let joining = held == 0;
    let members = holders + usize::from(joining);
    let due = (room / (members + 1)).max(1);
    let limit = if joining { room } else { room.saturating_sub(due) };
    if lazy {
        held.saturating_mul(2) < due
            && total.saturating_mul(2) < limit
            // Taken, the member is one of `members` holding records.
            && fits(held + 1, total + 1, members, room, false)
    } else {
        held < due && total < limit
    }
}

/// The channel, shared out among those who fill it (remediation plan M28),
/// at three levels: among the realms' shares and the one every
/// unauthenticated peer takes; within that one among the groups of sources
/// its peers come from ([`SourceGroup`]); and within each group among its
/// peers ([`SourcePeer`], remediation plan M31). Each level is shared out as
/// [`fits`] says.
///
/// Besides the queue, the places (L-1179): one for the first record a caller
/// waits on of each share holding records, while places are free — one for
/// each tenant served and [`SPARE_PLACES`] — so a share arriving never waits
/// on the queue's free room. Only a share's records past its place are
/// shared out in the queue.
struct Shares {
    queue: usize,
    /// The groups the unauthenticated share is divided among: every
    /// [`SourceGroup`], unless the queue is too small to give each group
    /// [`GROUP_ROOM_FLOOR`] — then fewer, each the groups it folds together.
    groups: u16,
    /// The tenants the server serves, once it has said
    /// ([`AuditHandle::reserve_for`]): a place for each.
    served: std::sync::OnceLock<Arc<engram_authz::RealmsServed>>,
    /// Places held, each by the share whose first record it holds.
    placed: AtomicUsize,
    /// Shares holding records in the queue — past their places — the
    /// unauthenticated one counted once however many of its groups do.
    active: AtomicUsize,
    /// Records the shares hold in the queue, together: past their places.
    total: AtomicUsize,
    /// Commands on the channel the trail's thread has not yet taken off it
    /// ([`Channel`]).
    on_channel: AtomicUsize,
    /// What the unauthenticated share holds.
    unauthenticated: std::sync::Mutex<Unauthenticated>,
    /// Records each realm's share holds; a realm holding none has no entry,
    /// so the map holds no more realms than the channel holds records.
    realms: Vec<std::sync::Mutex<BTreeMap<Realm, Holds>>>,
}

/// The places kept besides one for each tenant served (L-1179): for the
/// shares that are no tenant's — the one every unauthenticated peer takes,
/// the system realm's, which administrators and the server's own keys are
/// charged to — and for a principal acting in a realm no namespace is
/// declared for yet. Past them a share arriving is shared out in the queue.
/// A trail the server never told of its tenants keeps no places at all.
pub const SPARE_PLACES: usize = 64;

/// What one realm's share holds: its records, and whether one of them holds
/// a place.
#[derive(Clone, Copy, Default)]
struct Holds {
    records: usize,
    placed: bool,
}

impl Holds {
    /// Its records in the queue: those past its place.
    fn queued(&self) -> usize {
        self.records - usize::from(self.placed)
    }
}

/// The unauthenticated share's records: in all, and by source group — a
/// group holding none has no entry — and whether one of them holds a place.
#[derive(Default)]
struct Unauthenticated {
    held: usize,
    groups: BTreeMap<SourceGroup, Group>,
    placed: bool,
}

/// One source group's records: in all, and by peer — a peer holding none
/// has no entry, so the map holds no more peers than the channel holds
/// records.
#[derive(Default)]
struct Group {
    held: usize,
    peers: BTreeMap<SourcePeer, usize>,
}

impl Unauthenticated {
    /// What group `g` holds, what its peer `p` holds of that, and how many
    /// of its peers hold records.
    fn holds(&self, g: SourceGroup, p: SourcePeer) -> (usize, usize, usize) {
        self.groups
            .get(&g)
            .map_or((0, 0, 0), |grp| (grp.held, grp.peers.get(&p).copied().unwrap_or(0), grp.peers.len()))
    }

    /// Its records in the queue: those past its place.
    fn queued(&self) -> usize {
        self.held - usize::from(self.placed)
    }
}

/// The least room a group's peers share (remediation plan M31), wherever
/// the queue holds a group this much. A queue too small to give each of the
/// [`SOURCE_GROUPS`] groups this much, out of a third of it — the
/// unauthenticated share's room beside one realm's share and one arriving —
/// is divided among fewer groups, each folding several together. Divided
/// among all of them, a group's room was one record: a peer holding it held
/// its whole group back, and the share-out among a group's peers had
/// nothing to share.
const GROUP_ROOM_FLOOR: usize = 4;

impl Shares {
    fn new(queue: usize) -> Shares {
        // A group's part is the third divided by one more than the groups
        // (`group_room`), so the floor must fit in the third once for each
        // group and once more. Counted as the third divided by the floor,
        // every queue from 24 to 779 gave a group three records, or two.
        let groups = (queue / 3 / GROUP_ROOM_FLOOR)
            .saturating_sub(1)
            .clamp(1, usize::from(SOURCE_GROUPS));
        Shares {
            queue,
            groups: u16::try_from(groups).unwrap_or(SOURCE_GROUPS),
            served: std::sync::OnceLock::new(),
            placed: AtomicUsize::new(0),
            active: AtomicUsize::new(0),
            total: AtomicUsize::new(0),
            on_channel: AtomicUsize::new(0),
            unauthenticated: std::sync::Mutex::new(Unauthenticated::default()),
            realms: (0..SHARDS).map(|_| std::sync::Mutex::new(BTreeMap::new())).collect(),
        }
    }

    fn realm_shard(&self, r: Realm) -> &std::sync::Mutex<BTreeMap<Realm, Holds>> {
        &self.realms[r.0 as usize % SHARDS]
    }

    /// The places kept besides the queue: one for each tenant served now,
    /// and [`SPARE_PLACES`] — none on a trail never told of its tenants,
    /// which shares every record out in the queue.
    fn places(&self) -> usize {
        self.served.get().map_or(0, |s| s.get().saturating_add(SPARE_PLACES))
    }

    /// The most commands the channel holds now beside the records holding a
    /// place: the queue, and as many again as places are held. A record
    /// holding a place is never refused by the channel — the place is its
    /// room — and the rest, the server's own records, which no share is
    /// charged for, among them, meet the queue as they always have.
    fn bound(&self) -> usize {
        self.queue.saturating_add(self.placed())
    }

    /// The places held now.
    fn placed(&self) -> usize {
        self.placed.load(Ordering::Acquire)
    }

    /// Whether a place is free.
    fn place_free(&self) -> bool {
        self.placed() < self.places()
    }

    /// A place, taken — or `false`, every one held.
    fn take_place(&self) -> bool {
        let places = self.places();
        self.placed
            .fetch_update(Ordering::AcqRel, Ordering::Acquire, |n| (n < places).then_some(n + 1))
            .is_ok()
    }

    /// `n` commands taken off the channel by the trail's thread.
    fn taken_off(&self, n: usize) {
        let _ = self
            .on_channel
            .fetch_update(Ordering::AcqRel, Ordering::Acquire, |c| Some(c.saturating_sub(n)));
    }

    /// What the unauthenticated share may hold, as `u` holds now: its due in
    /// the queue, which its groups share out among themselves, and its place
    /// if it holds one.
    fn unauthenticated_room(&self, u: &Unauthenticated) -> usize {
        let members = self.active.load(Ordering::Acquire) + usize::from(u.queued() == 0);
        (self.queue / (members + 1)).max(1) + usize::from(u.placed)
    }

    /// The group `g` is counted in: itself, or the one it is folded into.
    fn folded(&self, g: SourceGroup) -> SourceGroup {
        SourceGroup(g.0 % self.groups)
    }

    /// What one group's peers may hold together, of the unauthenticated
    /// share's `room`: the group's part when every group holds records. A
    /// fixed part rather than its due among the groups holding records now,
    /// which is larger while few do: a group that took that early kept it,
    /// so a peer with an address in group after group filled the share, and
    /// no fresh source in any of those groups had room for its failed LOGON.
    fn group_room(&self, room: usize) -> usize {
        (room / (usize::from(self.groups) + 1)).max(1)
    }

    /// Whether a share holding `queued` in the queue fits one more there.
    fn fits_channel(&self, queued: usize, lazy: bool) -> bool {
        fits(queued, self.total.load(Ordering::Acquire), self.active.load(Ordering::Acquire), self.queue, lazy)
    }

    /// Room in the queue for one more record of a share holding `held`
    /// there, counted in the total — or `false`.
    fn take_total(&self, held: usize, lazy: bool) -> bool {
        let holders = self.active.load(Ordering::Acquire);
        let mut total = self.total.load(Ordering::Acquire);
        loop {
            if !fits(held, total, holders, self.queue, lazy) {
                return false;
            }
            match self.total.compare_exchange_weak(total, total + 1, Ordering::AcqRel, Ordering::Acquire) {
                Ok(_) => return true,
                Err(now) => total = now,
            }
        }
    }

    /// [`Shares::take_total`], counting a share that held nothing in the
    /// queue among those that do.
    fn take_queued(&self, queued: usize, lazy: bool) -> bool {
        if !self.take_total(queued, lazy) {
            return false;
        }
        if queued == 0 {
            self.active.fetch_add(1, Ordering::AcqRel);
        }
        true
    }

    /// Room for one more record of `share`, taken, and where — or `None`,
    /// its share at its bound. A `lazy` record takes only room nothing else
    /// needs, and never a place: a place is for the record a caller waits
    /// on.
    fn take(&self, share: AuditShare, lazy: bool) -> Option<Room> {
        match share {
            AuditShare::Unauthenticated(g, p) => {
                let g = self.folded(g);
                let mut u = lock(&self.unauthenticated);
                let (held, mine, peers) = u.holds(g, p);
                let room = self.unauthenticated_room(&u);
                if !fits(held, u.held, u.groups.len(), room, lazy)
                    || !fits(mine, held, peers, self.group_room(room), lazy)
                {
                    return None;
                }
                let placed = !lazy && !u.placed && self.take_place();
                if !placed && !self.take_queued(u.queued(), lazy) {
                    return None;
                }
                u.placed |= placed;
                u.held += 1;
                let group = u.groups.entry(g).or_default();
                group.held += 1;
                *group.peers.entry(p).or_default() += 1;
                Some(Room::of(placed))
            }
            AuditShare::Realm(r) => {
                let mut realms = lock(self.realm_shard(r));
                let holds = realms.get(&r).copied().unwrap_or_default();
                let placed = !lazy && !holds.placed && self.take_place();
                if !placed && !self.take_queued(holds.queued(), lazy) {
                    return None;
                }
                realms.insert(
                    r,
                    Holds {
                        records: holds.records + 1,
                        placed: holds.placed || placed,
                    },
                );
                Some(Room::of(placed))
            }
        }
    }

    /// `n` records of `share` are durable, or never reached the channel. A
    /// share keeps its place while it holds any record, so they leave the
    /// queue first, and the place with its last.
    fn release(&self, share: AuditShare, n: usize) {
        // What left the queue, whether the share left it, and whether its
        // place was given back.
        let (dequeued, emptied, unplaced) = match share {
            AuditShare::Unauthenticated(g, p) => {
                let g = self.folded(g);
                let mut u = lock(&self.unauthenticated);
                if let Some(group) = u.groups.get_mut(&g) {
                    match group.peers.get_mut(&p) {
                        Some(h) if *h > n => *h -= n,
                        Some(_) => {
                            group.peers.remove(&p);
                        }
                        None => {}
                    }
                    group.held = group.held.saturating_sub(n);
                    if group.held == 0 {
                        u.groups.remove(&g);
                    }
                }
                let before = u.queued();
                u.held = u.held.saturating_sub(n);
                let unplaced = u.placed && u.held == 0;
                if unplaced {
                    u.placed = false;
                }
                let after = u.queued();
                (before - after, before > 0 && after == 0, unplaced)
            }
            AuditShare::Realm(r) => {
                let mut realms = lock(self.realm_shard(r));
                match realms.get_mut(&r) {
                    Some(h) if h.records > n => {
                        let before = h.queued();
                        h.records -= n;
                        let after = h.queued();
                        (before - after, before > 0 && after == 0, false)
                    }
                    Some(h) => {
                        let (before, placed) = (h.queued(), h.placed);
                        realms.remove(&r);
                        (before, before > 0, placed)
                    }
                    None => (0, false, false),
                }
            }
        };
        let _ = self
            .total
            .fetch_update(Ordering::AcqRel, Ordering::Acquire, |t| Some(t.saturating_sub(dequeued)));
        if emptied {
            self.active.fetch_sub(1, Ordering::AcqRel);
        }
        if unplaced {
            self.placed.fetch_sub(1, Ordering::AcqRel);
        }
    }

    /// Whether `share` has room for one more record, of the kind that is
    /// refused rather than dropped when there is none: a place, if it holds
    /// none and one is free, or room in the queue.
    fn has_room(&self, share: AuditShare) -> bool {
        match share {
            AuditShare::Unauthenticated(g, p) => {
                let u = lock(&self.unauthenticated);
                let (held, mine, peers) = u.holds(self.folded(g), p);
                let room = self.unauthenticated_room(&u);
                fits(held, u.held, u.groups.len(), room, false)
                    && fits(mine, held, peers, self.group_room(room), false)
                    && ((!u.placed && self.place_free()) || self.fits_channel(u.queued(), false))
            }
            AuditShare::Realm(r) => {
                let holds = lock(self.realm_shard(r)).get(&r).copied().unwrap_or_default();
                (!holds.placed && self.place_free()) || self.fits_channel(holds.queued(), false)
            }
        }
    }
}

/// Where [`Shares::take`] took room for a record (L-1179).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Room {
    /// Its share's place: the channel never refuses it.
    Place,
    /// The queue, shared out.
    Queue,
}

impl Room {
    fn of(placed: bool) -> Room {
        if placed { Room::Place } else { Room::Queue }
    }
}

/// The trail's channel (L-1179): refused once the commands on it reach the
/// trail's bound — the queue, and as many again as places are held
/// ([`Shares::bound`]) — as a channel made that size refuses, except that a
/// record holding a place is never refused: the place is its room. So the
/// channel grows as shares take places, up to one for each tenant served,
/// and a tenant onboarded by statement has its place from its first record
/// and not from the next restart. Unbounded beneath: only what is on it
/// takes memory.
struct Channel {
    tx: Sender<Cmd>,
    shares: Arc<Shares>,
}

// A refused command comes back whole, as `SyncSender::try_send` hands it
// back: every caller takes it back and offers it again or answers it, and a
// box would cost an allocation at every refusal of a full trail.
#[allow(clippy::result_large_err)]
impl Channel {
    fn new(tx: Sender<Cmd>, shares: Arc<Shares>) -> Channel {
        Channel { tx, shares }
    }

    /// Put `cmd` on the channel — or hand it back, `Full` at the bound and
    /// `Disconnected` once the trail's thread has let go of its end.
    fn try_send(&self, cmd: Cmd) -> Result<(), TrySendError<Cmd>> {
        self.send_in(Room::Queue, cmd)
    }

    /// [`Channel::try_send`] of a record whose room [`Shares::take`] took
    /// in `room`: one holding a place is refused only by a stopped trail.
    fn send_in(&self, room: Room, cmd: Cmd) -> Result<(), TrySendError<Cmd>> {
        let on = &self.shares.on_channel;
        let counted = match room {
            Room::Place => {
                on.fetch_add(1, Ordering::AcqRel);
                true
            }
            Room::Queue => {
                let bound = self.shares.bound();
                on.fetch_update(Ordering::AcqRel, Ordering::Acquire, |n| (n < bound).then_some(n + 1)).is_ok()
            }
        };
        if !counted {
            return Err(TrySendError::Full(cmd));
        }
        self.tx.send(cmd).map_err(|std::sync::mpsc::SendError(cmd)| {
            self.shares.taken_off(1);
            TrySendError::Disconnected(cmd)
        })
    }
}

/// The part of the channel records nobody waits for may hold — lazy events,
/// a session's opening or closing, a key the ring made — wherever they are
/// charged: half of it, the rest kept for the records a caller waits on (the
/// remediation plan's audit follow-ups). A pass of the trail takes the whole
/// channel, and a flood of lazy events refilled every slot a pass freed
/// before a waited record's next try, so a refusal's record, or an
/// administrative statement's, waited pass after pass — longer the busier
/// the host, past the two seconds an administrative statement waits. Held
/// to half, a pass also takes half as long behind a flood. Held so only
/// while the trail shares its channel out: the arm M28's cost is measured
/// against ([`AuditHandle::aggregate`]) takes each record on its own. Each
/// such record holds its place under that arm all the same, refused none
/// ([`LazyRoom::hold`]), so the part counts every one the channel holds
/// when the trail shares again.
///
/// A queue of one keeps nothing apart: half of it is its one place, which
/// a lazy event charged to no share may hold. One charged to a share never
/// takes the last room its share has ([`fits`]), so there it is dropped.
///
/// The key records the ring's listener tells ([`KeysOnTheTrail`]) are held
/// here too, aside from the channel, for the trail's next pass to take
/// first ([`LazyRoom::hold_aside`]): sent on the channel, each one a miss
/// told while the trail waited woke its thread — a futex wake, or its
/// Windows equivalent, on the statement's own thread — and a pass of its
/// own with an fsync (L-1136). Held aside, they wake nothing until there are
/// [`KEY_RECORDS_A_WAKE`] of them, and the one that makes them that many is
/// sent on the channel and wakes the trail for them all: one wake for that
/// many misses where misses are sparse, and where they come back to back,
/// as many sent as before while the trail's pass syncs and the aside stays
/// that small. Fewer reach the chain with the trail's next pass: the next
/// record anything sends it, or its tick, a second at most.
struct LazyRoom {
    /// The places held: one for each record nobody waits for that is in the
    /// channel or held aside, and taken off by no pass yet.
    held: AtomicUsize,
    /// Half the queue, or what a measurement set ([`AuditHandle::hold_lazy_events_to`]).
    room: AtomicUsize,
    /// The key records held aside for the trail's next pass.
    aside: std::sync::Mutex<Aside>,
    /// How many key records make a wake: [`KEY_RECORDS_A_WAKE`], or the
    /// queue where it holds fewer — a queue of one sends every one.
    wake_at: usize,
    /// How key records reach the trail, as a [`KeyArm`]: held aside as the
    /// words they name, as every trail holds them, or one of the arms that
    /// is measured against ([`AuditHandle::tell_key_records`]), never a
    /// deployment.
    key_arm: AtomicU8,
}

/// How the ring's key records reach the trail ([`AuditHandle::tell_key_records`]).
/// Every trail holds each aside as the few words it names; the other two are
/// the arms that is measured against, one binary running all three (L-1136).
/// A measurement's alone: no server sets one.
#[doc(hidden)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum KeyArm {
    /// Held aside as a [`KeyRecord`], its message made by the trail's thread
    /// as its pass takes it, and one record in [`KEY_RECORDS_A_WAKE`] sent to
    /// wake the trail for the rest: every trail's.
    Aside = 0,
    /// Each record sent on the channel, waking the trail's thread if it
    /// waits.
    Sent = 1,
    /// Its message made on the telling thread, the event's string among it,
    /// and the whole message held aside, or sent as it makes a wake: what
    /// every trail did before the record held aside was made compact.
    Eager = 2,
}

/// How many key records held aside make a wake of the trail's thread: the
/// one that makes them this many is sent on the channel instead
/// ([`LazyRoom::hold_aside`]).
const KEY_RECORDS_A_WAKE: usize = 64;

/// What [`LazyRoom::hold_aside`] holds for the trail's next pass.
#[derive(Default)]
struct Aside {
    records: Vec<KeyRecord>,
    /// The whole messages held aside in the arm that makes each on the
    /// telling thread ([`KeyArm::Eager`]): empty on every trail a server
    /// runs.
    messages: Vec<Msg>,
    /// Set as the trail stops, once it has taken its last: a record held
    /// after it would be written by nobody.
    closed: bool,
}

/// [`LazyRoom::hold_aside`]'s refusal: the trail has stopped.
struct AsideClosed;

impl LazyRoom {
    fn new(queue: usize) -> LazyRoom {
        LazyRoom {
            held: AtomicUsize::new(0),
            room: AtomicUsize::new((queue / 2).max(1)),
            aside: std::sync::Mutex::new(Aside::default()),
            wake_at: queue.clamp(1, KEY_RECORDS_A_WAKE),
            key_arm: AtomicU8::new(KeyArm::Aside as u8),
        }
    }

    /// Hold `r` aside for the trail's next pass, waking nothing: `Ok(None)`.
    /// `Ok(Some(r))` when it is the one that makes a wake, to be sent on the
    /// channel, where it wakes the trail for those held aside, which its
    /// pass takes first; refused once the trail has stopped.
    fn hold_aside(&self, r: KeyRecord) -> Result<Option<KeyRecord>, AsideClosed> {
        let mut aside = lock(&self.aside);
        if aside.closed {
            return Err(AsideClosed);
        }
        if aside.records.len() + 1 >= self.wake_at {
            return Ok(Some(r));
        }
        aside.records.push(r);
        Ok(None)
    }

    /// [`LazyRoom::hold_aside`] of a whole message, made on the telling
    /// thread: the arm the compact record is measured against
    /// ([`KeyArm::Eager`]), as every trail held its key records before.
    fn hold_aside_whole(&self, m: Msg) -> Result<Option<Msg>, AsideClosed> {
        let mut aside = lock(&self.aside);
        if aside.closed {
            return Err(AsideClosed);
        }
        if aside.messages.len() + 1 >= self.wake_at {
            return Ok(Some(m));
        }
        aside.messages.push(m);
        Ok(None)
    }

    /// What is held aside, for the pass taking it: the records, and the
    /// whole messages of the arm that makes them on the telling thread. Each
    /// place is left with room for as many as make a wake, so a teller
    /// holding one aside does not grow it.
    fn take_aside(&self) -> (Vec<KeyRecord>, Vec<Msg>) {
        let mut aside = lock(&self.aside);
        let records = if aside.records.is_empty() {
            Vec::new()
        } else {
            std::mem::replace(&mut aside.records, Vec::with_capacity(self.wake_at))
        };
        let messages = if aside.messages.is_empty() {
            Vec::new()
        } else {
            std::mem::replace(&mut aside.messages, Vec::with_capacity(self.wake_at))
        };
        (records, messages)
    }

    /// What is held aside, as the trail stops: nothing is held after it.
    fn close_aside(&self) -> (Vec<KeyRecord>, Vec<Msg>) {
        let mut aside = lock(&self.aside);
        aside.closed = true;
        (std::mem::take(&mut aside.records), std::mem::take(&mut aside.messages))
    }

    /// Room for one more lazy event, taken — or `false`, the lazy events'
    /// part full.
    fn take(&self) -> bool {
        let room = self.room.load(Ordering::Relaxed);
        self.held
            .fetch_update(Ordering::AcqRel, Ordering::Acquire, |h| (h < room).then_some(h + 1))
            .is_ok()
    }

    /// One more lazy event, offered while the trail takes each record on its
    /// own ([`AuditHandle::aggregate`] off): no room is asked of it, but it
    /// holds its place until the trail takes it off all the same (L-1540).
    /// Every record nobody waits for holds one, so the part counts every
    /// such record the channel holds, and once the trail shares again those
    /// offered after are held to what is left. Counted only while it shared,
    /// the part was given back by every one taken off, those that held none
    /// among them, and the events offered after a switch filled it again
    /// behind those queued before it, past half the channel.
    fn hold(&self) {
        self.held.fetch_add(1, Ordering::AcqRel);
    }

    /// `n` lazy events are out of the channel, or never reached it.
    fn release(&self, n: usize) {
        let _ = self
            .held
            .fetch_update(Ordering::AcqRel, Ordering::Acquire, |h| Some(h.saturating_sub(n)));
    }
}

/// Which realm a counted refusal is counted under.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Filed {
    /// The realm it is filed under.
    In(Realm),
    /// Every realm past the first [`REALMS_COUNTED_APART`] its actor named in
    /// the interval: one count, filed under the system realm.
    Elsewhere,
}

/// Which principal a refusal before authentication claimed, as its
/// repetitions are counted (remediation plan M31).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
enum Claim {
    /// It claimed none — or it repeats by its actor, who is its `who`.
    Nobody,
    /// The principal it claimed: a digest of its issuer and subject, as
    /// `who` is of its source.
    Named([u8; 32]),
    /// Every principal past the first [`CLAIMS_COUNTED_APART`] its source
    /// claimed in the interval: one count.
    Others,
}

/// What a repeated refusal's repetitions are counted under: the share it is
/// charged to and who repeats it — a digest of the source's address or the
/// actor's identity, so a long subject costs the tracking no more than a
/// short one — its kind and what of it a client cannot vary, the principal
/// it claimed before authentication, and the realm it is filed under. In
/// that order, so one actor's tallies of one kind of refusal are neighbours
/// whatever realms they name, and one source's whatever principals it
/// claims.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
struct RepeatKey {
    share: AuditShare,
    who: [u8; 32],
    kind: &'static str,
    detail: String,
    claim: Claim,
    filed: Filed,
}

impl RepeatKey {
    fn new(charge: &Charge<'_>, realm: Realm, actor: Option<(Realm, &str, &str)>, event: &AuditEvent) -> Option<RepeatKey> {
        let who = match (charge.repeats, actor) {
            (Repeats::Never, _) => return None,
            (Repeats::ByActor, Some((_, issuer, subject))) => digest(&[b"actor", issuer.as_bytes(), subject.as_bytes()]),
            (Repeats::ByActor, None) => digest(&[b"actor"]),
            // By the source, not the address: an IPv6 source is its /64.
            (Repeats::BySource(source), _) => digest(&[b"source", source_prefix(source).as_bytes()]),
        };
        // Labels from code, never a client's text: a scheme and reason, an
        // action, a refused connection's cause — so a source's refusals for
        // two causes are two counts, each naming its own.
        let detail = match event {
            AuditEvent::AuthFailed { scheme, reason, .. } => format!("{scheme} {reason}"),
            AuditEvent::Denied { action, .. } => action.clone(),
            AuditEvent::TlsRefused { cause: Some(cause) } => cause.clone(),
            _ => String::new(),
        };
        // Before authentication, by the principal claimed too (remediation
        // plan M31): one source's guesses at two accounts are two counts,
        // each naming its account, not one naming whichever came last.
        let claim = match (charge.repeats, event.claimed().and_then(engram_audit::Party::named)) {
            (Repeats::BySource(_), Some((issuer, subject))) => {
                Claim::Named(digest(&[b"claimed", issuer.as_bytes(), subject.as_bytes()]))
            }
            _ => Claim::Nobody,
        };
        Some(RepeatKey {
            share: charge.share,
            who,
            kind: event.name(),
            detail,
            claim,
            filed: Filed::In(realm),
        })
    }

    /// One shard per share — for a peer, its group's — so a share's tallies
    /// are counted against its allowance under one lock.
    fn shard(&self) -> usize {
        match self.share {
            AuditShare::Unauthenticated(g, _) => usize::from(g.0) % SHARDS,
            AuditShare::Realm(r) => r.0 as usize % SHARDS,
        }
    }

    /// Whether the realm it is filed under is one its actor's refusals are
    /// always counted apart under: its session's own, or the system realm.
    fn files_at_home(&self) -> bool {
        match self.filed {
            Filed::In(r) => r == SYSTEM_REALM || self.share == AuditShare::Realm(r),
            Filed::Elsewhere => true,
        }
    }

    /// Its tallies under every realm that is not [`Filed::Elsewhere`].
    fn any_realm(&self) -> std::ops::Range<RepeatKey> {
        let at = |filed| RepeatKey {
            filed,
            ..self.clone()
        };
        at(Filed::In(Realm(0)))..at(Filed::Elsewhere)
    }

    /// Its source's tallies under every principal it claimed apart, in the
    /// realm it is filed under.
    fn any_claim(&self) -> std::ops::Range<RepeatKey> {
        let at = |claim| RepeatKey {
            claim,
            filed: Filed::In(Realm(0)),
            ..self.clone()
        };
        at(Claim::Named([0; 32]))..at(Claim::Others)
    }
}

/// The tracking allowance of `share`.
fn tracked_for(share: AuditShare) -> usize {
    match share {
        AuditShare::Unauthenticated(..) => GROUP_REPEATS_TRACKED,
        AuditShare::Realm(_) => REALM_REPEATS_TRACKED,
    }
}

/// What a share's tallies count against: its realm's allowance, or its
/// source group's — every peer of a group against one, so the peers of one
/// group use up the counting of no other, and a flood from many peers of a
/// group no more than its own.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Allowance {
    Group(SourceGroup),
    Realm(Realm),
}

impl Allowance {
    fn of(share: AuditShare) -> Allowance {
        match share {
            AuditShare::Unauthenticated(g, _) => Allowance::Group(g),
            AuditShare::Realm(r) => Allowance::Realm(r),
        }
    }
}

fn digest(parts: &[&[u8]]) -> [u8; 32] {
    let mut d = ring::digest::Context::new(&ring::digest::SHA256);
    for p in parts {
        d.update(&(p.len() as u64).to_be_bytes());
        d.update(p);
    }
    let mut out = [0u8; 32];
    out.copy_from_slice(d.finish().as_ref());
    out
}

/// The latest repetition counted, as it would have been recorded.
struct Latest {
    at_ms: u64,
    realm: Realm,
    actor: Option<(Realm, String, String)>,
    connection: Option<u64>,
    event: AuditEvent,
}

struct Tally {
    /// When the interval's first was seen.
    started_ms: u64,
    /// Repetitions counted since it.
    count: u64,
    latest: Option<Latest>,
    /// Whether the trail has taken the interval's first. Until it has, a
    /// repetition is a first too: none is counted behind a record that may
    /// never be.
    taken: bool,
    /// Which first the tally waits on: the latest handed out for it.
    first: u64,
}

#[derive(Default)]
struct RepeatShard {
    tallies: BTreeMap<RepeatKey, Tally>,
    /// The tallies each allowance holds; one holding none has no entry.
    held: BTreeMap<Allowance, usize>,
    /// Intervals that ended with a count, met again before the audit thread
    /// wrote them: theirs to write on its next pass.
    ended: Vec<(Latest, u64)>,
    /// The last first handed out.
    firsts: u64,
}

impl RepeatShard {
    /// Where `key`'s repetitions are counted: under the principal it
    /// claimed, unless its source's refusals of its kind are counted apart
    /// under [`CLAIMS_COUNTED_APART`] other principals already; and under its
    /// realm, unless its actor's refusals of its kind are counted apart under
    /// [`REALMS_COUNTED_APART`] other realms already.
    fn placed(&self, mut key: RepeatKey) -> RepeatKey {
        if self.tallies.contains_key(&key) {
            return key;
        }
        if matches!(key.claim, Claim::Named(_))
            && self.tallies.range(key.any_claim()).take(CLAIMS_COUNTED_APART).count() >= CLAIMS_COUNTED_APART
        {
            key.claim = Claim::Others;
        }
        if key.files_at_home() {
            return key;
        }
        let apart = self
            .tallies
            .range(key.any_realm())
            .filter(|(k, _)| !k.files_at_home())
            .take(REALMS_COUNTED_APART)
            .count();
        if apart >= REALMS_COUNTED_APART {
            key.filed = Filed::Elsewhere;
        }
        key
    }
}

/// A first's claim on the tally it starts: confirmed once the trail takes
/// it, given up if the trail refuses it or cannot make it durable.
#[derive(Clone)]
struct Pending {
    key: RepeatKey,
    first: u64,
}

/// Whether a repeated refusal is its interval's first.
enum Seen {
    /// A record of its own — with its claim on the tally it starts, when
    /// its share has room to track one.
    First(Option<Pending>),
    /// Counted into its interval's record.
    Counted,
}

/// Repeated refusals, counted between the records that carry them.
struct RepeatCounts {
    shards: Vec<std::sync::Mutex<RepeatShard>>,
    /// Whether repetitions are counted and records charged to their shares
    /// at all: `false` only for the arm M28's cost is measured against
    /// ([`AuditHandle::aggregate`]).
    aggregating: AtomicBool,
}

impl RepeatCounts {
    fn new() -> RepeatCounts {
        RepeatCounts {
            shards: (0..SHARDS).map(|_| std::sync::Mutex::new(RepeatShard::default())).collect(),
            aggregating: AtomicBool::new(true),
        }
    }

    /// One repetition of `key` at `now_ms`: its interval's first, or counted
    /// — `latest` made only then.
    fn see(&self, key: RepeatKey, now_ms: u64, latest: impl FnOnce() -> Latest) -> Seen {
        let mut shard = lock(&self.shards[key.shard()]);
        let key = shard.placed(key);
        shard.firsts += 1;
        let first = shard.firsts;
        let RepeatShard { tallies, held, ended, .. } = &mut *shard;
        if let Some(t) = tallies.get_mut(&key) {
            if now_ms < t.started_ms.saturating_add(REPEAT_INTERVAL_MS) {
                if t.taken {
                    t.count += 1;
                    let mut l = latest();
                    if key.filed == Filed::Elsewhere {
                        // Filed under the system realm, its actor named as
                        // in any record filed there.
                        l.realm = SYSTEM_REALM;
                        if let Some(a) = l.actor.as_mut() {
                            a.0 = SYSTEM_REALM;
                        }
                    }
                    t.latest = Some(l);
                    return Seen::Counted;
                }
                // Its first is not taken yet: this one is a first too, and
                // the tally waits on it.
                t.first = first;
                return Seen::First(Some(Pending { key, first }));
            }
            // Its interval ended unwritten: the thread writes the count, and
            // this repetition starts the next interval.
            if let Some(l) = t.latest.take() {
                ended.push((l, t.count));
            }
            t.started_ms = now_ms;
            t.count = 0;
            t.taken = false;
            t.first = first;
            return Seen::First(Some(Pending { key, first }));
        }
        let mine = held.get(&Allowance::of(key.share)).copied().unwrap_or(0);
        if mine >= tracked_for(key.share) {
            return Seen::First(None);
        }
        held.insert(Allowance::of(key.share), mine + 1);
        tallies.insert(
            key.clone(),
            Tally {
                started_ms: now_ms,
                count: 0,
                latest: None,
                taken: false,
                first,
            },
        );
        Seen::First(Some(Pending { key, first }))
    }

    /// The trail took `p`'s first: repetitions are counted behind it.
    fn taken(&self, p: &Pending) {
        let mut shard = lock(&self.shards[p.key.shard()]);
        if let Some(t) = shard.tallies.get_mut(&p.key).filter(|t| t.first == p.first) {
            t.taken = true;
        }
    }

    /// `p`'s first was refused, or not made durable in time: the next
    /// repetition is the first again, so none is counted behind a record
    /// that never was. What was counted behind it already is written all
    /// the same.
    fn forget(&self, p: &Pending) {
        let mut shard = lock(&self.shards[p.key.shard()]);
        let RepeatShard { tallies, held, ended, .. } = &mut *shard;
        match tallies.get(&p.key) {
            Some(t) if t.first == p.first => {}
            // Gone, or waiting on a later first.
            _ => return,
        }
        if let Some(t) = tallies.remove(&p.key) {
            if let Some(l) = t.latest {
                ended.push((l, t.count));
            }
            untrack(held, p.key.share);
        }
    }

    /// The counts of every interval ended by `now_ms` — or, for a trail
    /// stopping, of every interval — each with the latest repetition it
    /// counts; the tracking of those intervals ends with them.
    fn due(&self, now_ms: u64, all: bool) -> Vec<(Latest, u64)> {
        let mut out = Vec::new();
        for s in &self.shards {
            let mut shard = lock(s);
            let RepeatShard { tallies, held, ended, .. } = &mut *shard;
            out.append(ended);
            tallies.retain(|k, t| {
                let over = all || now_ms >= t.started_ms.saturating_add(REPEAT_INTERVAL_MS);
                if over {
                    if let Some(l) = t.latest.take() {
                        out.push((l, t.count));
                    }
                    untrack(held, k.share);
                }
                !over
            });
        }
        out
    }
}

/// One tally fewer for `share`.
fn untrack(held: &mut BTreeMap<Allowance, usize>, share: AuditShare) {
    let allowance = Allowance::of(share);
    if let Some(h) = held.get_mut(&allowance) {
        *h -= 1;
        if *h == 0 {
            held.remove(&allowance);
        }
    }
}

/// A repetition as its interval's count keeps it: a denial with the first
/// [`COUNTED_RESOURCE_BYTES`] of its resource.
fn kept(event: AuditEvent) -> AuditEvent {
    match event {
        AuditEvent::Denied {
            action,
            resource,
            statement,
        } => AuditEvent::Denied {
            action,
            resource: engram_audit::SchemaName(clipped(resource.0, COUNTED_RESOURCE_BYTES)),
            statement,
        },
        other => other,
    }
}

/// The record a counted interval is written as: its latest repetition,
/// standing for every one counted — its source and the principal it
/// claimed among it (remediation plan M31), and a throttled login's
/// refusals the count too, as a rate limit's are.
fn counted_event(event: AuditEvent, count: u64) -> AuditEvent {
    match event {
        AuditEvent::LoginThrottled { source, claimed, .. } => AuditEvent::LoginThrottled {
            refusals: count,
            source,
            claimed,
        },
        other => other,
    }
}

fn clipped(mut s: String, max: usize) -> String {
    if s.len() > max {
        let mut end = max;
        while !s.is_char_boundary(end) {
            end -= 1;
        }
        s.truncate(end);
        s.push('…');
    }
    s
}

/// What the audit thread is sent.
enum Cmd {
    /// A record to append.
    Record(Msg),
    /// A key record to append, made into its message by the trail's thread
    /// as it takes it ([`KeyRecord`]): the one that makes a wake of the
    /// records held aside, or each one in the arm that sends every one.
    Key(KeyRecord),
    /// Stop: make what is queued durable, publish a beacon for it, say
    /// whether that beacon is out, and exit — whoever else still holds a
    /// handle. See [`close_every_trail`].
    Stop(Sender<bool>),
    /// Place or lift a legal hold ([`AuditHandle::legal_hold`]).
    Hold(Hold),
    /// Erase a subject ([`AuditHandle::erase_subject`]).
    Erase(Erase),
    /// Ask which held realms' records name a subject
    /// ([`AuditHandle::holds_naming`]).
    Ask(Ask),
}

/// A legal hold placed on a realm, or lifted, by statement (remediation plan
/// M35): the trail records it and holds the realm, or lets it go, in one
/// step on its own thread, so no rotation runs between the two.
struct Hold {
    realm: Realm,
    on: bool,
    at_ms: u64,
    /// The record's sequence number once it is durable, or why it is not.
    done: Answer,
}

/// A subject erased by statement (remediation plan M35): the trail erases it
/// wherever it holds it and records each pseudonym it unlinked, on its own
/// thread, which is the only one that writes the subject table — and writes
/// the table before it answers, since an erasure a restart undid would be
/// none.
struct Erase {
    issuer: String,
    subject: String,
    at_ms: u64,
    /// The request an approval runs the erasure for, which the trail records
    /// the erasure was made for ([`engram_audit::ERASURE_MADE_FOR`]): `None`
    /// for an erasure run at once.
    request: Option<String>,
    /// The realms the security catalogue keeps under a legal hold, beside
    /// the trail's own: while one of either keeps records that may name the
    /// subject, nothing is erased.
    held: BTreeSet<Realm>,
    /// How many pseudonyms no longer resolve, once their records are durable
    /// and the subject table on disk holds the erasure; or why not.
    done: ErasureAnswer,
}

/// Where an erasure's caller is told how many pseudonyms it unlinked, or
/// why it erased nothing or did not confirm what it erased.
type ErasureAnswer = Sender<Result<u64, NotErased>>;

/// Why the audit thread did not erase a subject, or did not confirm what it
/// erased.
#[derive(Debug, Clone, PartialEq, Eq)]
enum NotErased {
    /// A legal hold on this realm keeps records that may name the subject:
    /// nothing was erased.
    Held(Realm),
    /// The note that finishes the erasure after a crash ([`ERASURES_FILE`])
    /// could not be written, so nothing was erased: why, naming it.
    Unnoted(String),
    /// The chain's file refuses every write, so the erasure was not run and
    /// nothing was erased: why, naming what the file refused.
    Unwritable(String),
    /// The erasure was made, and the sync that was to make its records
    /// durable failed before the chain's fsync, so the subject table on disk
    /// does not take it until one makes them so (L-1736): why, naming the
    /// failure.
    Unsynced(String),
    /// The erasure was made, its records are on the disk and the subject
    /// table on disk holds it, and the sync's beacon that was to attest the
    /// records could not be published (L-1736): why, naming the failure.
    Unattested(String),
    /// The erasure's records could not all be appended, or the subject
    /// table did not reach the disk: why.
    Failed(String),
}

/// A question an erasure asks before it is made, answered once the records
/// sent before it are taken.
enum Ask {
    /// The realms under a legal hold — the trail's, and `held`, the
    /// catalogue's — whose records may name `subject` of `issuer`
    /// ([`engram_audit::AuditLog::held_naming`]; the owner's decision of
    /// 2026-10-17), of the table as it stands.
    HoldsNaming {
        issuer: String,
        subject: String,
        held: BTreeSet<Realm>,
        done: Sender<Vec<Realm>>,
    },
    /// Whether the chain records an erasure made for `request` at or after
    /// `since_ms` ([`AuditHandle::erasure_made_for`], L-1706), or why it
    /// could not be read.
    ErasureMade {
        request: String,
        since_ms: u64,
        done: Sender<Result<bool, String>>,
    },
}

/// Why the trail did not confirm an erasure ([`AuditHandle::erase_subject`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ErasureUnconfirmed {
    /// The trail did not take it — stopped, or its channel full — and nothing
    /// was erased.
    NotTaken,
    /// The trail took it and did not confirm, in time, that its records are
    /// durable and the subject table on disk holds it — or, for an
    /// approval's, that it recorded the request it was made for: it may be
    /// done, or yet be. Erasing a subject again is harmless — what is gone
    /// stays gone.
    Unconfirmed,
    /// The trail refused it, and erased nothing: a legal hold on this realm
    /// keeps records that may name the subject.
    Held(Realm),
    /// The trail refused it, and erased nothing: it could not write the note,
    /// `erasures.pending` in its directory, by which the next start finishes
    /// an erasure a crash cut short — and an erasure made without one, cut
    /// short, would link the subject to its records again. Why, naming the
    /// note and what the disk said.
    Unnoted(String),
    /// The trail refused it, and erased nothing: the chain's file refuses
    /// every write since one failed, so no record of the erasure could be
    /// kept, and the trail takes none until it is opened afresh. Why, naming
    /// what the file refused.
    Unwritable(String),
    /// The trail made it, and did not confirm it: the sync that was to make
    /// its records durable failed before the chain's fsync, so they may not
    /// be on the disk (L-1736). The subject table on disk still links the
    /// subject, and takes the erasure only once the chain's fsync makes its
    /// records durable; until then the note in the trail's directory,
    /// `erasures.pending`, has the next start finish it from whatever of its
    /// records reached the disk. It may be done, or yet be. Why, naming the
    /// failure.
    Unsynced(String),
    /// The trail made it, and did not confirm it: its records are on the
    /// disk and the subject table on disk no longer links the subject, but
    /// the beacon that was to attest the records could not be published
    /// (L-1736), and the trail takes no record until one is. Done, its
    /// records unattested. Why, naming the failure.
    Unattested(String),
}

/// Every trail this process started, held by the sending half its handles
/// share and only weakly — so a stop can reach each one, and a trail whose
/// handles have all let go still stops as it always did.
static TRAILS: std::sync::Mutex<Vec<Weak<Channel>>> = std::sync::Mutex::new(Vec::new());

/// The stops of the process's trails that are under way — each out of
/// [`TRAILS`], its answer not yet in — and how many of the stops that ended
/// did not confirm a beacon. A trail leaves the list as its stop is asked
/// and is counted here in the same step, so [`close_every_trail`] can wait
/// for a stop it did not ask: a process that exits the moment that returns,
/// as on a console close, would cut a stop under way off before its last
/// beacon, and say every trail was closed.
struct Stops {
    under_way: usize,
    unconfirmed: usize,
}

static STOPS: std::sync::Mutex<Stops> = std::sync::Mutex::new(Stops {
    under_way: 0,
    unconfirmed: 0,
});

/// Woken as each stop under way ends.
static STOPPED: std::sync::Condvar = std::sync::Condvar::new();

/// How many of this process's trails ended a stop without confirming its
/// last beacon, however long ago: what the binary's console stop exits by,
/// since a stop that failed before it began is in no list it reads.
pub fn stops_unconfirmed() -> usize {
    lock(&STOPS).unconfirmed
}

/// A stop counted under way has its answer: its beacon confirmed, or not.
fn stop_ended(beaconed: bool) {
    let mut s = lock(&STOPS);
    s.under_way = s.under_way.saturating_sub(1);
    if !beaconed {
        s.unconfirmed += 1;
    }
    STOPPED.notify_all();
}

/// Why a record found no room, in words: its share at its bound, or the
/// channel full, for as long as `wait` gave it.
fn no_room_within(wait: Duration) -> String {
    format!(
        "no room for it in its share of the trail's channel or in the channel, within {} ms",
        wait.as_millis()
    )
}

/// Why a record whose reply waits for it, and which is taken at once or
/// refused, found no room, in words.
const NO_ROOM_NOW: &str = "no room for it in its share of the trail's channel or in the channel";

/// How long a caller that may not act before the trail confirms it waits:
/// `production`, the bound a server keeps for an administrative statement's
/// record (remediation plan M29), a legal hold (M35) or an erasure. In this
/// crate's own test build the bound is a loaded runner's instead, on every
/// thread that has not asked for the server's (`TrailWait::servers`, in a test
/// build): a test whose trail is healthy waited the server's two seconds for a
/// disk that the rest of the suite kept busy, and was refused for it (ledger
/// L-2001); a test that stalls the trail on purpose asks for the server's
/// bound, since a refusal within it is what it shows. A build that serves has
/// no such lever.
pub(crate) fn trail_wait(production: Duration) -> Duration {
    #[cfg(test)]
    {
        if !SERVERS_BOUND.with(std::cell::Cell::get) {
            return TrailWait::PATIENT;
        }
    }
    production
}

#[cfg(test)]
std::thread_local! {
    /// Whether this thread waits the server's bound ([`trail_wait`]).
    static SERVERS_BOUND: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

/// The server's own bound on [`trail_wait`], on this thread while it lives:
/// for a test that stalls the trail on purpose. The bound before it is
/// restored when dropped.
#[cfg(test)]
pub(crate) struct TrailWait(bool);

#[cfg(test)]
impl TrailWait {
    /// The bound a test build waits when the trail is not stalled on purpose:
    /// longer than a loaded runner's disk takes, shorter than a test's own
    /// deadlines.
    pub(crate) const PATIENT: Duration = Duration::from_secs(60);

    /// Wait the server's bound on this thread until dropped.
    pub(crate) fn servers() -> TrailWait {
        TrailWait(SERVERS_BOUND.with(|c| c.replace(true)))
    }
}

#[cfg(test)]
impl Drop for TrailWait {
    fn drop(&mut self) {
        SERVERS_BOUND.with(|c| c.set(self.0));
    }
}

/// Why a record taken was refused, in words: not durable within `wait`.
fn late_by(wait: Duration) -> String {
    format!("taken, and not durable within {} ms", wait.as_millis())
}

/// What a record is, for the line that names it refused: its kind, and what
/// of it the server named — an administrative statement's command, a
/// privileged operation's, a key event's, a refusal's scheme and reason or
/// action — never a client's text.
pub(crate) fn described(e: &AuditEvent) -> String {
    match e {
        AuditEvent::Ddl { command, .. } => format!("ddl {command}"),
        AuditEvent::Privileged { op, .. } | AuditEvent::Key { op, .. } => format!("{} {op}", e.name()),
        AuditEvent::AuthFailed { scheme, reason, .. } => format!("auth_failed {scheme} {reason}"),
        AuditEvent::Denied { action, .. } => format!("denied {action}"),
        other => other.name().to_string(),
    }
}

/// How often the server's log names a record its caller waited for that
/// the trail refused, for one kind of record refused for one cause: a
/// refusal a flood repeats is a line an interval, which says how many more
/// there were since the last.
const REFUSAL_LINE_EVERY_MS: u64 = 10_000;

/// When each kind of record, refused for each cause, was last named on the
/// log, and how many like it were refused since. The kinds and causes are
/// the server's own labels, so this holds a bounded number of entries; it is
/// emptied of the stale ones should it ever hold many.
type RefusalLines = BTreeMap<(String, &'static str), (u64, u64)>;

static REFUSAL_LINES: std::sync::Mutex<RefusalLines> = std::sync::Mutex::new(BTreeMap::new());

/// Name on the server's log a record its caller waited for that the trail
/// refused — `what` it was, the `cause` and, in words, `why` — and whether
/// its caller went on without it (`fail_open`) or was refused: what a
/// client is told is only that the audit trail is unavailable, so without
/// this line nothing said which record a refused statement's was, or why
/// (the remediation plan's audit follow-ups). One line an interval for
/// each kind and cause.
fn log_refused(what: &str, cause: &'static str, why: &str, went_on: bool) {
    let now = crate::unix_ms();
    let more = {
        let mut lines = lock(&REFUSAL_LINES);
        if lines.len() >= 256 {
            lines.retain(|_, (at, _)| now.saturating_sub(*at) < REFUSAL_LINE_EVERY_MS);
        }
        let (at, since) = lines.entry((what.to_string(), cause)).or_insert((0, 0));
        if *at != 0 && now.saturating_sub(*at) < REFUSAL_LINE_EVERY_MS {
            *since += 1;
            return;
        }
        *at = now.max(1);
        std::mem::take(since)
    };
    let more = if more > 0 {
        format!(" ({more} more like it since the last line)")
    } else {
        String::new()
    };
    let verdict = if went_on { "its caller went on without it" } else { "its caller was refused" };
    engram_observe::log_warn!(
        "[engram-server] the audit trail refused a record its caller waited for ({what}): {why}; {verdict}{more}"
    );
}

// The causes [`log_refused`] tells apart, one line an interval each.
const NO_ROOM: &str = "no room";
const STOPPED_TRAIL: &str = "stopped";
const LATE: &str = "late";
const NOT_WRITTEN: &str = "not written";
const REFUSING: &str = "refusing";

/// What the trail answered a record its caller waits for, by `deadline`.
enum Waited {
    /// Durable, at this sequence number.
    Durable(u64),
    /// The trail could not make it durable, and said why.
    Failed(String),
    /// Not answered by the deadline.
    Late,
    /// A stop cut the wait short.
    Stopping,
}

/// Wait on `answer` until `deadline` — and, with `stopping`, until it says
/// the caller's thread is to end, looked at every 50 ms meanwhile.
fn waited(answer: &Receiver<Result<u64, String>>, deadline: std::time::Instant, stopping: Option<&dyn Fn() -> bool>) -> Waited {
    loop {
        let left = deadline.saturating_duration_since(std::time::Instant::now());
        let slice = match stopping {
            Some(_) => left.min(Duration::from_millis(50)),
            None => left,
        };
        match answer.recv_timeout(slice) {
            Ok(Ok(seq)) => return Waited::Durable(seq),
            Ok(Err(e)) => return Waited::Failed(e),
            // Left in the channel of a trail that stopped, and dropped with it.
            Err(RecvTimeoutError::Disconnected) => {
                return Waited::Failed("the trail stopped before it was written".into());
            }
            Err(RecvTimeoutError::Timeout) => {
                if stopping.is_some_and(|s| s()) {
                    return Waited::Stopping;
                }
                if std::time::Instant::now() >= deadline {
                    return Waited::Late;
                }
            }
        }
    }
}

/// The audit trail could not take a durable record in time.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuditUnavailable;

impl std::fmt::Display for AuditUnavailable {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("the audit trail is unavailable")
    }
}

/// A handle on the audit thread. Cloned into every thread that records.
#[derive(Clone)]
pub struct AuditHandle {
    tx: Arc<Channel>,
    policy: FullPolicy,
    /// Set when a record could not be taken or made durable; cleared when the
    /// thread has drained its channel onto disk. Under `fail_closed` new
    /// statements are refused while it is set.
    refusing: Arc<AtomicBool>,
    /// Held by the audit thread around each batch; a test holds it to stall
    /// the thread and fill the channel.
    paused: Arc<std::sync::Mutex<()>>,
    thread: Arc<std::sync::Mutex<Option<std::thread::JoinHandle<()>>>>,
    /// The channel's shares (remediation plan M28).
    shares: Arc<Shares>,
    /// The part of the channel lazy events may hold ([`LazyRoom`]).
    lazy_room: Arc<LazyRoom>,
    /// Repeated refusals being counted.
    repeats: Arc<RepeatCounts>,
    /// Told when the chain's file refuses a write ([`AuditHandle::on_log_refused`]).
    log_refused: Arc<LogRefused>,
    /// Lazy events dropped and not yet handed to the chain.
    losses: Arc<std::sync::Mutex<Losses>>,
    /// Rung by the trail's thread each time it has answered tickets.
    answered: Arc<Answered>,
    /// A slow disk a measurement asked for ([`AuditHandle::delay_syncs`]).
    sync_delay: Arc<SyncDelay>,
    /// The identities each tenant's realm holds in the subject table, which
    /// the gates of a login and a grant read (L-962).
    roll: Arc<SubjectRoll>,
    /// The thread's [`Health::fail_sync`] (tests only:
    /// [`AuditHandle::fail_next_sync`]).
    #[cfg(test)]
    fail_sync: Arc<AtomicBool>,
    /// The thread's [`Health::cut_syncs_short`] (tests only:
    /// [`AuditHandle::cut_syncs_short`]).
    #[cfg(test)]
    cut_syncs_short: Arc<AtomicBool>,
    /// The thread's [`Health::fail_made_for`] (tests only:
    /// [`AuditHandle::fail_next_made_for`]).
    #[cfg(test)]
    fail_made_for: Arc<AtomicBool>,
}

/// Who is told the chain's file refused a write: set once a database owns
/// the trail, read by the trail's thread when a sync fails.
type LogRefused = std::sync::Mutex<Option<Arc<dyn Fn(&str) + Send + Sync>>>;

/// How long each batch's fsync is held back before it runs, told the chain's
/// length as it begins ([`AuditHandle::delay_syncs`]).
type SyncsDelayed = std::sync::Mutex<Option<Arc<dyn Fn(u64) -> Duration + Send + Sync>>>;

/// How long each step of the trail's own files is held back as it begins,
/// told the step's name ([`AuditHandle::delay_files`]).
type FilesDelayed = std::sync::Mutex<Option<Arc<dyn Fn(&'static str) -> Duration + Send + Sync>>>;

/// A slow disk a measurement or a test asked for: none unless one set it.
#[derive(Default)]
struct SyncDelay {
    /// Before each batch's fsync.
    sync: SyncsDelayed,
    /// As each step of the trail's own files begins.
    files: FilesDelayed,
}

/// A bell the trail's thread rings each time it has answered tickets
/// (remediation plan L14), for a thread that waits on many tickets at once:
/// the audit-release thread. A ticket's own channel wakes only a thread
/// waiting on that ticket, so one waiting on each in turn kept every held
/// batch behind the slowest record before it. A count of the rings, so a
/// waiter that read it before it last looked is woken by any ring since.
///
/// The waiter's own arrivals — a held batch handed to it — wake it too, and
/// are counted apart: they answer no ticket, so the pass they wake looks at
/// what arrived and not again at every ticket it holds.
///
/// It carries, beside, what the trail's thread is doing and since when, and
/// when it last rang: what the release thread names a record that was not
/// durable in time by (ledger L-2552).
#[derive(Default)]
pub(crate) struct Answered {
    rings: std::sync::Mutex<Rings>,
    rung: std::sync::Condvar,
    /// When the trail last rang, in monotonic microseconds; 0 before it has.
    rung_at_us: AtomicU64,
    /// The step the trail's thread is in ([`TrailStep`], by its number).
    step: AtomicU64,
    /// When it entered that step, in monotonic microseconds.
    step_since_us: AtomicU64,
    /// The longest step it has finished since the release thread last held
    /// nothing, in microseconds, and which it was.
    longest_us: AtomicU64,
    longest_step: AtomicU64,
}

/// What has woken an [`Answered`] waiter so far.
#[derive(Clone, Copy, Default, PartialEq, Eq)]
pub(crate) struct Rings {
    /// The trail's rings: each after it has answered tickets.
    pub(crate) answered: u64,
    /// The batches handed to the waiter.
    pub(crate) arrived: u64,
}

impl Answered {
    /// Ring: tickets may have been answered since the count was read.
    pub(crate) fn ring(&self) {
        self.rung_at_us.store(crate::mono_micros(), Ordering::Release);
        lock(&self.rings).answered += 1;
        self.rung.notify_all();
    }

    /// When the trail last rang, in monotonic microseconds; 0 before it has.
    pub(crate) fn rung_at_us(&self) -> u64 {
        self.rung_at_us.load(Ordering::Acquire)
    }

    /// The trail's thread entered `step` at `now_us`.
    fn enter(&self, step: TrailStep, now_us: u64) {
        self.step_since_us.store(now_us, Ordering::Release);
        self.step.store(step as u64, Ordering::Release);
    }

    /// The step the trail's thread is in, and when it entered it, in
    /// monotonic microseconds. The two are read apart, so a step entered
    /// between the reads may be named with the time of the one before it.
    pub(crate) fn step(&self) -> (TrailStep, u64) {
        let step = TrailStep::numbered(self.step.load(Ordering::Acquire));
        (step, self.step_since_us.load(Ordering::Acquire))
    }

    /// The trail's thread finished `step`, which took `micros`: kept when it
    /// is the longest since the release thread last held nothing.
    fn took(&self, step: TrailStep, micros: u64) {
        if micros > self.longest_us.load(Ordering::Acquire) {
            self.longest_step.store(step as u64, Ordering::Release);
            self.longest_us.store(micros, Ordering::Release);
        }
    }

    /// The longest step the trail's thread has finished since the release
    /// thread last held nothing, and how long it took: `None` before one.
    pub(crate) fn longest_step(&self) -> Option<(TrailStep, u64)> {
        let micros = self.longest_us.load(Ordering::Acquire);
        (micros > 0).then(|| (TrailStep::numbered(self.longest_step.load(Ordering::Acquire)), micros))
    }

    /// The release thread holds nothing: what any record it takes next
    /// waits behind begins now.
    pub(crate) fn forget_longest_step(&self) {
        self.longest_us.store(0, Ordering::Release);
    }

    /// A batch was handed to the waiter: it wakes, and no ticket was
    /// answered by this.
    pub(crate) fn arrive(&self) {
        lock(&self.rings).arrived += 1;
        self.rung.notify_all();
    }

    /// The rings so far: read before looking at tickets, and handed to
    /// [`Answered::wait_past`] after.
    pub(crate) fn rings(&self) -> Rings {
        *lock(&self.rings)
    }

    /// Wait until it has rung, or a batch arrived, since `seen` was read, or
    /// until `until`.
    pub(crate) fn wait_past(&self, seen: Rings, until: std::time::Instant) {
        let mut rings = lock(&self.rings);
        while *rings == seen {
            let left = until.saturating_duration_since(std::time::Instant::now());
            if left.is_zero() {
                return;
            }
            rings = self.rung.wait_timeout(rings, left).unwrap_or_else(|e| e.into_inner()).0;
        }
    }
}

/// Events dropped and not yet on the chain (remediation plan M34): lazy
/// ones, and under `fail_open` records the trail could not take. Shared by
/// the trail's handles, which drop them, and its thread, which hands them to
/// the next record it writes to report.
struct Losses {
    /// The last record made durable — a loss starting now is after it.
    durable: u64,
    /// Events dropped since the thread last took them.
    dropped: u64,
    /// The record that was durable when the first of them was dropped.
    since: u64,
    /// Lazy events offered once the trail had stopped: counted dropped, as
    /// every dropped one is, and owed to no record, so the thread never
    /// takes them. This trail's own count, which the process's counter
    /// mixes with every other trail's drops.
    after_stop: u64,
}

/// Why a charged record is refused.
enum NotTaken {
    /// Its share is at its bound, or the channel is full.
    NoRoom,
    /// The trail has stopped.
    Stopped,
    /// It was taken and is not durable in time: the trail still writes it.
    Late,
}

impl AuditHandle {
    /// Offer a lazy event. Never blocks: a full channel — or the part of it
    /// lazy events may hold, half of it — drops it, counts it, and leaves
    /// the loss for the next record the trail writes to report; a stopped
    /// trail drops it and counts it. Charged to no share: for the server's
    /// own records, which no client causes. A session's go through
    /// [`AuditHandle::lazy_charged`].
    pub fn lazy(&self, realm: Realm, connection: Option<u64>, event: AuditEvent) {
        self.lazy_at(realm, connection, event, crate::unix_ms())
    }

    /// [`AuditHandle::lazy`], stamped `at_ms`.
    fn lazy_at(&self, realm: Realm, connection: Option<u64>, event: AuditEvent, at_ms: u64) {
        // Its place held either way; refused for want of room only while
        // the trail shares its channel out.
        if self.aggregating() {
            if !self.lazy_room.take() {
                return self.dropped();
            }
        } else {
            self.lazy_room.hold();
        }
        let m = Msg {
            at_ms,
            realm,
            actor: None,
            connection,
            event,
            share: None,
            claim: None,
            done: None,
            act: None,
            offered_us: crate::mono_micros(),
        };
        let given_back = || self.lazy_room.release(1);
        match self.tx.try_send(Cmd::Record(m)) {
            Ok(()) => {}
            Err(TrySendError::Full(_)) => {
                given_back();
                self.dropped();
            }
            Err(TrySendError::Disconnected(_)) => {
                given_back();
                self.dropped_by_a_stopped_trail();
            }
        }
    }

    /// A lazy event dropped: counted, and kept for the next record the trail
    /// writes to report (remediation plan M34). A dropped event takes no
    /// sequence number, so without the report a loss was a gap no one
    /// reading the chain could see.
    fn dropped(&self) {
        counters::LAZY_DROPPED.fetch_add(1, Ordering::Relaxed);
        self.lost();
    }

    /// A lazy event offered to a trail that has stopped: dropped and
    /// counted as every dropped lazy event is, and owed to no record — the
    /// trail writes none again, and its last record reported what its stop
    /// left behind. Counted for this trail too, apart from what it owes.
    fn dropped_by_a_stopped_trail(&self) {
        counters::LAZY_DROPPED.fetch_add(1, Ordering::Relaxed);
        lock(&self.losses).after_stop += 1;
    }

    /// An event the trail never took, kept for the next record it writes to
    /// report.
    fn lost(&self) {
        let mut l = lock(&self.losses);
        if l.dropped == 0 {
            l.since = l.durable;
        }
        l.dropped += 1;
    }

    /// A record the trail had no room for, under `fail_open`, whose caller
    /// goes on without it: a loss, reported as a dropped lazy event's is
    /// (remediation plan M34). Under `fail_closed` its caller is refused,
    /// and nothing it did is off the record.
    fn lost_open(&self) {
        if self.policy == FullPolicy::FailOpen {
            self.lost();
        }
    }

    /// Record an event and wait until it is durable, or until `wait` passes.
    /// For a connection's own thread — never an engine worker, which a full
    /// channel would park here. Charged to no share, and a refusal makes the
    /// trail refuse every record until it has drained: for the server's own
    /// records. A client's go through [`AuditHandle::durable_charged`].
    ///
    /// Under `fail_open` a record that cannot be taken in time is counted and
    /// the caller proceeds as if it had been — and the next record the trail
    /// writes reports it lost; under `fail_closed` (the default) the caller
    /// refuses.
    pub fn durable(
        &self,
        realm: Realm,
        actor: Option<(Realm, &str, &str)>,
        connection: Option<u64>,
        event: AuditEvent,
        wait: Duration,
    ) -> Result<u64, AuditUnavailable> {
        self.durable_while(realm, actor, connection, event, wait, None)
    }

    /// [`AuditHandle::durable`], for a thread a stop ends — a certificate
    /// reloader: its wait, for room and for the record to be durable, is
    /// cut short once `stopping` says the thread is to end, and the caller
    /// is refused under either policy, so it does not act on a record it did
    /// not see made durable. That is no refusal of the trail's, which takes
    /// records as before; and a record it took before then may still be
    /// written.
    pub fn durable_unless(
        &self,
        realm: Realm,
        actor: Option<(Realm, &str, &str)>,
        connection: Option<u64>,
        event: AuditEvent,
        wait: Duration,
        stopping: &dyn Fn() -> bool,
    ) -> Result<u64, AuditUnavailable> {
        self.durable_while(realm, actor, connection, event, wait, Some(stopping))
    }

    fn durable_while(
        &self,
        realm: Realm,
        actor: Option<(Realm, &str, &str)>,
        connection: Option<u64>,
        event: AuditEvent,
        wait: Duration,
        stopping: Option<&dyn Fn() -> bool>,
    ) -> Result<u64, AuditUnavailable> {
        let what = described(&event);
        let (done_tx, done_rx) = channel();
        let mut m = Some(Cmd::Record(Msg {
            at_ms: crate::unix_ms(),
            realm,
            actor: actor.map(|(r, i, s)| (r, i.to_string(), s.to_string())),
            connection,
            event,
            share: None,
            claim: None,
            done: Some(done_tx),
            act: crate::unmade::act_here(),
            offered_us: crate::mono_micros(),
        }));
        let deadline = std::time::Instant::now() + wait;
        while let Some(msg) = m.take() {
            match self.tx.try_send(msg) {
                Ok(()) => break,
                Err(TrySendError::Full(back)) if std::time::Instant::now() < deadline => {
                    if stopping.is_some_and(|s| s()) {
                        return Err(AuditUnavailable);
                    }
                    m = Some(back);
                    std::thread::sleep(Duration::from_millis(1));
                }
                Err(TrySendError::Full(_)) => {
                    self.lost_open();
                    self.log_refused(&what, NO_ROOM, &no_room_within(wait));
                    return self.refuse();
                }
                Err(TrySendError::Disconnected(_)) => {
                    self.log_refused(&what, STOPPED_TRAIL, "the trail has stopped");
                    return self.refuse();
                }
            }
        }
        match waited(&done_rx, deadline, stopping) {
            Waited::Durable(seq) => Ok(seq),
            Waited::Stopping => Err(AuditUnavailable),
            Waited::Failed(e) => {
                self.log_refused(&what, NOT_WRITTEN, &format!("the trail could not make it durable: {e}"));
                self.refuse()
            }
            Waited::Late => {
                self.log_refused(&what, LATE, &late_by(wait));
                self.refuse()
            }
        }
    }

    /// [`log_refused`], by this trail's policy.
    fn log_refused(&self, what: &str, cause: &'static str, why: &str) {
        log_refused(what, cause, why, self.policy == FullPolicy::FailOpen);
    }

    /// Record an event, returning the ticket that resolves when it is durable
    /// — for a reply the server holds until then. Never blocks. A full
    /// channel is `Err` under `fail_closed`, and under `fail_open` a ticket
    /// already resolved with an error, which the holder releases anyway — a
    /// loss the next record the trail writes reports.
    /// Charged to no share, and a refusal makes the trail refuse every record
    /// until it has drained: for the server's own records. A session's go
    /// through [`AuditHandle::ticketed_charged`].
    pub fn ticketed(
        &self,
        realm: Realm,
        actor: Option<(Realm, &str, &str)>,
        connection: Option<u64>,
        event: AuditEvent,
    ) -> Result<Receiver<Result<u64, String>>, AuditUnavailable> {
        let (done_tx, done_rx) = channel();
        let m = Msg {
            at_ms: crate::unix_ms(),
            realm,
            actor: actor.map(|(r, i, s)| (r, i.to_string(), s.to_string())),
            connection,
            event,
            share: None,
            claim: None,
            done: Some(done_tx),
            act: crate::unmade::act_here(),
            offered_us: crate::mono_micros(),
        };
        if let Err(e) = self.tx.try_send(Cmd::Record(m)) {
            counters::DURABLE_REFUSED.fetch_add(1, Ordering::Relaxed);
            self.refusing.store(true, Ordering::Release);
            match &e {
                TrySendError::Full(Cmd::Record(m)) => self.log_refused(&described(&m.event), NO_ROOM, NO_ROOM_NOW),
                TrySendError::Disconnected(Cmd::Record(m)) => {
                    self.log_refused(&described(&m.event), STOPPED_TRAIL, "the trail has stopped")
                }
                _ => {}
            }
            if self.policy == FullPolicy::FailClosed {
                return Err(AuditUnavailable);
            }
            if matches!(e, TrySendError::Full(_)) {
                self.lost_open();
            }
            if let TrySendError::Full(Cmd::Record(m)) | TrySendError::Disconnected(Cmd::Record(m)) = e {
                if let Some(d) = m.done {
                    let _ = d.send(Err("the audit trail is unavailable".into()));
                }
            }
        }
        Ok(done_rx)
    }

    /// [`AuditHandle::lazy`], charged to `share` (remediation plan M28): a
    /// share at its bound drops the event and counts it, as a full channel
    /// does, so a flood of connections opening fills no one else's share.
    /// It takes only room no refusal needs: a droppable record is taken
    /// while its share holds less than half what it may, and while the lazy
    /// events' half of the channel has room, so records that
    /// cost their sender nothing never hold back a LOGON whose failure would
    /// need that room. One offered to a stopped trail is dropped and counted,
    /// and owed to no record.
    pub fn lazy_charged(&self, share: AuditShare, realm: Realm, connection: Option<u64>, event: AuditEvent) {
        self.lazy_charged_at(share, realm, connection, event, crate::unix_ms())
    }

    /// [`AuditHandle::lazy_charged`], stamped `at_ms`, when what it records
    /// happened: for a record written after it — a session's opening, held
    /// until the session's first record of its own (ledger L-2134).
    pub fn lazy_charged_at(
        &self,
        share: AuditShare,
        realm: Realm,
        connection: Option<u64>,
        event: AuditEvent,
        at_ms: u64,
    ) {
        if !self.aggregating() {
            return self.lazy_at(realm, connection, event, at_ms);
        }
        let m = Msg {
            at_ms,
            realm,
            actor: None,
            connection,
            event,
            share: Some(share),
            claim: None,
            done: None,
            act: None,
            offered_us: crate::mono_micros(),
        };
        match self.offer(share, m, true) {
            Ok(()) => {}
            Err((NotTaken::Stopped, _)) => self.dropped_by_a_stopped_trail(),
            Err(_) => self.dropped(),
        }
    }

    /// [`AuditHandle::ticketed`], charged to `charge`'s share and, for a
    /// refusal that repeats, counted with its repetitions (remediation plan
    /// M28): `Ok(Some(ticket))` for a record of its own, `Ok(None)` for one
    /// counted into its interval's, which nothing waits for. Never blocks.
    ///
    /// A record its share has no room for is refused — `Err` under
    /// `fail_closed`, a ticket already resolved with an error under
    /// `fail_open` — and that is its share's refusal alone: the trail stays
    /// available to every other share. Only a stopped trail refuses all, and
    /// a trail refusing every record counts no repetition.
    pub fn ticketed_charged(
        &self,
        charge: Charge<'_>,
        realm: Realm,
        actor: Option<(Realm, &str, &str)>,
        connection: Option<u64>,
        event: AuditEvent,
    ) -> Result<Option<Receiver<Result<u64, String>>>, AuditUnavailable> {
        if !self.aggregating() {
            return self.ticketed(realm, actor, connection, event).map(Some);
        }
        let at_ms = crate::unix_ms();
        let key = RepeatKey::new(&charge, realm, actor, &event);
        let Some(pending) = self.repetition(key, at_ms, realm, actor, connection, &event)? else {
            return Ok(None);
        };
        let (done_tx, done_rx) = channel();
        let m = Msg {
            at_ms,
            realm,
            actor: actor.map(|(r, i, s)| (r, i.to_string(), s.to_string())),
            connection,
            event,
            share: Some(charge.share),
            claim: pending.clone().map(Box::new),
            done: Some(done_tx),
            act: crate::unmade::act_here(),
            offered_us: crate::mono_micros(),
        };
        match self.offer(charge.share, m, false) {
            Ok(()) => {
                if let Some(p) = &pending {
                    self.repeats.taken(p);
                }
                Ok(Some(done_rx))
            }
            Err((why, m)) => {
                if let Some(p) = &pending {
                    self.repeats.forget(p);
                }
                self.log_not_taken(&described(&m.event), &why, None);
                self.refuse_charged(&why)?;
                if let Some(d) = m.done {
                    let _ = d.send(Err("the audit trail is unavailable".into()));
                }
                Ok(Some(done_rx))
            }
        }
    }

    /// [`AuditHandle::durable`], charged and counted as
    /// [`AuditHandle::ticketed_charged`] is: `Ok(None)` for a repetition
    /// counted into its interval's record, which is not waited for. A share
    /// at its bound refuses at once; a full channel is waited on until `wait`
    /// passes. For a connection's own thread.
    pub fn durable_charged(
        &self,
        charge: Charge<'_>,
        realm: Realm,
        actor: Option<(Realm, &str, &str)>,
        connection: Option<u64>,
        event: AuditEvent,
        wait: Duration,
    ) -> Result<Option<u64>, AuditUnavailable> {
        if !self.aggregating() {
            return self.durable(realm, actor, connection, event, wait).map(Some);
        }
        let at_ms = crate::unix_ms();
        let key = RepeatKey::new(&charge, realm, actor, &event);
        let Some(pending) = self.repetition(key, at_ms, realm, actor, connection, &event)? else {
            return Ok(None);
        };
        let what = described(&event);
        // Not taken, or taken and not durable in time: the next repetition
        // is the first again.
        // `waited`: how long its caller waited for it, if it did.
        let refused = |me: &Self, why: NotTaken, waited: Option<Duration>| {
            if let Some(p) = &pending {
                me.repeats.forget(p);
            }
            me.log_not_taken(&what, &why, waited);
            me.refuse_charged(&why).map(|()| None)
        };
        let Some(room) = self.shares.take(charge.share, false) else {
            refused_at(charge.share);
            return refused(self, NotTaken::NoRoom, None);
        };
        let (done_tx, done_rx) = channel();
        let mut m = Some(Cmd::Record(Msg {
            at_ms,
            realm,
            actor: actor.map(|(r, i, s)| (r, i.to_string(), s.to_string())),
            connection,
            event,
            share: Some(charge.share),
            claim: pending.clone().map(Box::new),
            done: Some(done_tx),
            act: crate::unmade::act_here(),
            offered_us: crate::mono_micros(),
        }));
        let deadline = std::time::Instant::now() + wait;
        while let Some(msg) = m.take() {
            match self.tx.send_in(room, msg) {
                Ok(()) => break,
                Err(TrySendError::Full(back)) if std::time::Instant::now() < deadline => {
                    m = Some(back);
                    std::thread::sleep(Duration::from_millis(1));
                }
                Err(TrySendError::Full(_)) => {
                    self.shares.release(charge.share, 1);
                    return refused(self, NotTaken::NoRoom, Some(wait));
                }
                Err(TrySendError::Disconnected(_)) => {
                    self.shares.release(charge.share, 1);
                    return refused(self, NotTaken::Stopped, Some(wait));
                }
            }
        }
        if let Some(p) = &pending {
            self.repeats.taken(p);
        }
        match waited(&done_rx, deadline, None) {
            Waited::Durable(seq) => Ok(Some(seq)),
            // Taken, and not durable in time: this caller's refusal. A trail
            // that failed to write says so itself, and refuses everyone.
            Waited::Failed(e) => {
                if let Some(p) = &pending {
                    self.repeats.forget(p);
                }
                self.log_refused(&what, NOT_WRITTEN, &format!("the trail could not make it durable: {e}"));
                self.refuse_charged(&NotTaken::Late).map(|()| None)
            }
            Waited::Late | Waited::Stopping => refused(self, NotTaken::Late, Some(wait)),
        }
    }

    /// [`log_refused`] of a charged record refused for `why`, its caller
    /// having waited `wait` for it, if it waited.
    fn log_not_taken(&self, what: &str, why: &NotTaken, wait: Option<Duration>) {
        match (why, wait) {
            (NotTaken::NoRoom, Some(wait)) => self.log_refused(what, NO_ROOM, &no_room_within(wait)),
            (NotTaken::NoRoom, None) => self.log_refused(what, NO_ROOM, NO_ROOM_NOW),
            (NotTaken::Stopped, _) => self.log_refused(what, STOPPED_TRAIL, "the trail has stopped"),
            (NotTaken::Late, Some(wait)) => self.log_refused(what, LATE, &late_by(wait)),
            (NotTaken::Late, None) => self.log_refused(what, LATE, "taken, and not durable in time"),
        }
    }

    /// Whether the trail takes records charged to `share`: not while it
    /// refuses every record ([`AuditHandle::available`]), nor while that
    /// share is at its bound. Under `fail_open`, always.
    pub fn available_to(&self, share: AuditShare) -> bool {
        self.policy == FullPolicy::FailOpen
            || (self.available() && (!self.aggregating() || self.shares.has_room(share)))
    }

    /// Whether repetitions are counted and records charged to their shares
    /// ([`AuditHandle::aggregate`]). One relaxed load.
    fn aggregating(&self) -> bool {
        self.repeats.aggregating.load(Ordering::Relaxed)
    }

    /// Count the refusals a client repeats and charge every record to its
    /// share (remediation plan M28) — `true`, as every trail starts — or,
    /// `false`, take each record on its own and charged to no share, as
    /// before M28: the arm M28's cost is measured against (§4, RP7), never a
    /// deployment, since a flood of refusals can then fill the channel and
    /// refuse every tenant's records. Every handle on the trail takes it at
    /// once. The server sets it from [`crate::ServerConfig::audit_aggregation`].
    #[doc(hidden)]
    pub fn aggregate(&self, on: bool) {
        self.repeats.aggregating.store(on, Ordering::Relaxed);
    }

    /// Keep a place besides the queue for each tenant `served` counts, as it
    /// counts them from now on (L-1179): a share holding nothing takes a
    /// place for the first record its caller waits on, so its arrival is
    /// never refused for want of room, however many records the others hold
    /// or however many shares arrive in one pass. The channel's bound grows
    /// with the count, so a tenant onboarded by statement has its place from
    /// its first record. The places are one for each tenant `served` counts
    /// and [`SPARE_PLACES`] besides. The server tells its trail at boot; a
    /// trail never told keeps no places, and shares every record out in the
    /// queue. Told once: a later count is not taken.
    pub fn reserve_for(&self, served: Arc<engram_authz::RealmsServed>) {
        let _ = self.shares.served.set(served);
    }

    /// Whether the subject table takes `(issuer, subject)` as an identity of
    /// tenant `realm` (L-962): one the realm holds, or a new one while it
    /// holds fewer than `[audit] subjects_per_tenant` — held from now on.
    /// Asked before a login or a grant records anything, so one refused
    /// names no new identity on the trail: `Err` names the realm and its
    /// limit, for the refusal to say. The system realm is held to no limit.
    pub fn admit_subject(&self, realm: Realm, issuer: &str, subject: &str) -> Result<(), SubjectsAtLimit> {
        self.roll.admit(realm, issuer, subject)
    }

    /// `(issuer, subject)`, an identity of `realms`, acts outside them, and
    /// its record names it in the system realm (L-1615): the realms of them
    /// whose subject tables count it are kept beside its entry there, so a
    /// start counts it against them as the gates did. Said before the
    /// record is offered, so the pass that names it finds them.
    pub fn acting_outside(&self, realms: &BTreeSet<Realm>, issuer: &str, subject: &str) {
        self.roll.acting_outside(realms.iter().copied(), issuer, subject);
    }

    /// Hold back each batch's fsync, before it runs, by what `delay` answers
    /// — a slow disk, for measuring what the shares do while the trail is
    /// slow to drain (remediation plan V12). On the trail's own thread: the
    /// log beneath it is an engine crate's, with no clock to wait on. A
    /// measurement's alone; no server sets it.
    ///
    /// `delay` is told the chain's length as the batch's fsync begins: every
    /// record the batch makes durable has a lower sequence number than it,
    /// and every record a later batch takes a higher one. So a test reads
    /// which of the trail's passes made each record durable from the
    /// sequence number the record was answered with, and holds the trail to
    /// a number of passes, which no host's speed changes (ledger L-1572,
    /// L-1659).
    #[doc(hidden)]
    pub fn delay_syncs(&self, delay: impl Fn(u64) -> Duration + Send + Sync + 'static) {
        *lock(&self.sync_delay.sync) = Some(Arc::new(delay));
    }

    /// Hold back each step of the trail's own files — `export`, `table`,
    /// `rotation` — as it begins, by what `delay` answers when told the
    /// step's name: a slow disk under the files, for a test of what a record
    /// offered meanwhile waits for (ledger L-2552). `delay` runs on the
    /// trail's thread once the thread has looked for a waiting record and
    /// found none, or found one past the bound: a test may hold the step
    /// there, offer a record, and let it go, and the record waits for that
    /// step and is found before the next. A measurement's alone; no server
    /// sets it.
    #[doc(hidden)]
    pub fn delay_files(&self, delay: impl Fn(&'static str) -> Duration + Send + Sync + 'static) {
        *lock(&self.sync_delay.files) = Some(Arc::new(delay));
    }

    /// Let records nobody waits for — lazy events, a key the ring made —
    /// hold `places` of the channel between them, in place of half of it
    /// ([`LazyRoom`]): the whole queue is the arm that room is measured
    /// against, one binary running both. Every handle on the trail takes it
    /// at once. A measurement's alone; no server sets it.
    #[doc(hidden)]
    pub fn hold_lazy_events_to(&self, places: usize) {
        self.lazy_room.room.store(places.max(1), Ordering::Relaxed);
    }

    /// Tell the trail each key record the ring tells as `arm` says: held
    /// aside as the words it names, as every trail does
    /// ([`LazyRoom::hold_aside`]); sent on the channel, waking the trail's
    /// thread if it waits; or made into its whole message on the telling
    /// thread and held aside so, as every trail did before the record was
    /// made compact. The arms the aside and the compact record are measured
    /// against (L-1136), one binary running all three. Every handle on the
    /// trail takes it at once. A measurement's alone; no server sets it.
    #[doc(hidden)]
    pub fn tell_key_records(&self, arm: KeyArm) {
        self.lazy_room.key_arm.store(arm as u8, Ordering::Relaxed);
    }

    /// This repetition of `key`, if it repeats: `Ok(None)` when it is
    /// counted into its interval's record rather than taken on its own, and
    /// `Ok(Some(claim))` for a record of its own, with its claim on the
    /// tally it starts. A counted repetition is answered with no record of
    /// its own to wait for, so only a trail taking records counts one: under
    /// `fail_closed`, a trail refusing every record refuses it.
    fn repetition(
        &self,
        key: Option<RepeatKey>,
        at_ms: u64,
        realm: Realm,
        actor: Option<(Realm, &str, &str)>,
        connection: Option<u64>,
        event: &AuditEvent,
    ) -> Result<Option<Option<Pending>>, AuditUnavailable> {
        let Some(key) = key else {
            return Ok(Some(None));
        };
        if !self.available() {
            counters::DURABLE_REFUSED.fetch_add(1, Ordering::Relaxed);
            self.log_refused(
                &described(event),
                REFUSING,
                "the trail refuses every record until what it holds is on disk and its beacons publish",
            );
            return Err(AuditUnavailable);
        }
        let seen = self.repeats.see(key, at_ms, || Latest {
            at_ms,
            realm,
            actor: actor.map(|(r, i, s)| (r, i.to_string(), s.to_string())),
            connection,
            event: kept(event.clone()),
        });
        match seen {
            Seen::Counted => {
                counters::REPEATS_COUNTED.fetch_add(1, Ordering::Relaxed);
                Ok(None)
            }
            Seen::First(pending) => Ok(Some(pending)),
        }
    }

    /// Put a charged record on the channel, in its share's room — for a
    /// `lazy` one, only room no refusal needs, in the lazy events' part of
    /// the channel. Refused, it hands back why, and the record.
    fn offer(&self, share: AuditShare, m: Msg, lazy: bool) -> Result<(), (NotTaken, Box<Msg>)> {
        if lazy && !self.lazy_room.take() {
            return Err((NotTaken::NoRoom, Box::new(m)));
        }
        let Some(room) = self.shares.take(share, lazy) else {
            if lazy {
                self.lazy_room.release(1);
            }
            refused_at(share);
            return Err((NotTaken::NoRoom, Box::new(m)));
        };
        match self.tx.send_in(room, Cmd::Record(m)) {
            Ok(()) => Ok(()),
            Err(e) => {
                if lazy {
                    self.lazy_room.release(1);
                }
                self.shares.release(share, 1);
                let (why, cmd) = match e {
                    TrySendError::Full(c) => (NotTaken::NoRoom, c),
                    TrySendError::Disconnected(c) => (NotTaken::Stopped, c),
                };
                match cmd {
                    Cmd::Record(m) => Err((why, Box::new(m))),
                    Cmd::Key(_) | Cmd::Stop(_) | Cmd::Hold(_) | Cmd::Erase(_) | Cmd::Ask(_) => {
                        unreachable!("only a record is offered")
                    }
                }
            }
        }
    }

    /// A charged record refused: its caller's refusal, by the policy. Only a
    /// stopped trail makes the trail refuse every record. One its share or
    /// the channel had no room for is, under `fail_open`, a loss.
    fn refuse_charged(&self, why: &NotTaken) -> Result<(), AuditUnavailable> {
        counters::DURABLE_REFUSED.fetch_add(1, Ordering::Relaxed);
        match why {
            NotTaken::Stopped => self.refusing.store(true, Ordering::Release),
            NotTaken::NoRoom => self.lost_open(),
            NotTaken::Late => {}
        }
        match self.policy {
            FullPolicy::FailClosed => Err(AuditUnavailable),
            FullPolicy::FailOpen => Ok(()),
        }
    }

    /// Wait until the record `ticket` stands for is durable, or until `wait`
    /// passes — for a caller that may not act before its record is on disk:
    /// an administrative statement, whose change follows its record
    /// (remediation plan M29). A record not durable in time is refused as
    /// [`AuditHandle::durable`] refuses one, and one the trail found it
    /// could not make durable — a failed fsync, or no room under
    /// `fail_open` — is answered by the policy without being counted twice.
    ///
    /// A record refused is named on the server's log as `what` — its kind,
    /// and what the server named of it — with why.
    pub fn await_durable(
        &self,
        ticket: Receiver<Result<u64, String>>,
        wait: Duration,
        what: &str,
    ) -> Result<u64, AuditUnavailable> {
        match waited(&ticket, std::time::Instant::now() + wait, None) {
            Waited::Durable(seq) => Ok(seq),
            Waited::Failed(e) => {
                self.log_refused(what, NOT_WRITTEN, &format!("the trail could not make it durable: {e}"));
                match self.policy {
                    FullPolicy::FailClosed => Err(AuditUnavailable),
                    FullPolicy::FailOpen => Ok(u64::MAX),
                }
            }
            Waited::Late | Waited::Stopping => {
                self.log_refused(what, LATE, &late_by(wait));
                self.refuse()
            }
        }
    }

    /// Place a legal hold on `realm` (`on`), or lift it, and wait until the
    /// trail's record of it is durable, or until `wait` passes (remediation
    /// plan M35). From the pass that records it, the trail's rotations keep
    /// every record from the realm's oldest retained on, or no longer do.
    ///
    /// An administrative statement's engine worker sends it, so a full
    /// channel refuses at once rather than park the worker. `Err` — the
    /// trail did not take it, or could not make its record durable in time
    /// — under either policy: a hold the trail did not take keeps nothing,
    /// and the statement that asked for it must say so.
    pub fn legal_hold(&self, realm: Realm, on: bool, wait: Duration) -> Result<u64, AuditUnavailable> {
        let (done, answer) = channel();
        let hold = Hold {
            realm,
            on,
            at_ms: crate::unix_ms(),
            done,
        };
        if self.tx.try_send(Cmd::Hold(hold)).is_err() {
            counters::DURABLE_REFUSED.fetch_add(1, Ordering::Relaxed);
            return Err(AuditUnavailable);
        }
        match answer.recv_timeout(wait) {
            Ok(Ok(seq)) => Ok(seq),
            _ => {
                counters::DURABLE_REFUSED.fetch_add(1, Ordering::Relaxed);
                Err(AuditUnavailable)
            }
        }
    }

    /// Erase `subject` of `issuer` wherever the trail holds it (remediation
    /// plan M35) — its own pseudonym and the claims failed logins made in its
    /// name, in every realm — and wait until each erasure's record is durable
    /// and the subject table on disk holds it, or until `wait` passes. The
    /// answer is how many pseudonyms no longer resolve: none for a subject
    /// the trail does not hold. A source a peer connected from is erased as
    /// the name its pseudonym resolves as, issuer
    /// [`engram_audit::SOURCE_ISSUER`] and its address the subject: in
    /// every realm a session's opening or a refused login named it.
    ///
    /// As a legal hold's, an administrative statement's engine worker sends
    /// it, so a full channel refuses at once rather than park the worker;
    /// and it is `Err` under either policy, since an erasure the trail did
    /// not confirm may not have happened.
    ///
    /// Not while one of the trail's legal holds keeps records that may name
    /// the subject: [`ErasureUnconfirmed::Held`], and nothing is erased. Nor
    /// without the note by which the next start finishes an erasure a crash
    /// cut short: [`ErasureUnconfirmed::Unnoted`], naming it. Nor while the
    /// chain's file refuses every write: [`ErasureUnconfirmed::Unwritable`],
    /// naming what it refused. One made whose records the sync did not make
    /// durable is [`ErasureUnconfirmed::Unsynced`], naming the failure: the
    /// subject table on disk takes it only once the chain's fsync does. One
    /// whose records are on the disk, and whose beacon could not be
    /// published, is [`ErasureUnconfirmed::Unattested`], naming the failure:
    /// the table on disk takes it as at any other pass.
    pub fn erase_subject(&self, issuer: &str, subject: &str, wait: Duration) -> Result<u64, ErasureUnconfirmed> {
        self.erase_subject_unless_held(issuer, subject, &BTreeSet::new(), wait)
    }

    /// [`AuditHandle::erase_subject`], refused too while a hold on one of
    /// `held` — the realms the security catalogue keeps under a legal hold,
    /// a hold the trail may not have taken yet — keeps records that may name
    /// the subject. Asked on the trail's thread as it erases, of the subject
    /// table as it stands then (the owner's decision of 2026-10-17): no
    /// record taken, nor hold placed, since its caller asked is missed.
    pub fn erase_subject_unless_held(
        &self,
        issuer: &str,
        subject: &str,
        held: &BTreeSet<Realm>,
        wait: Duration,
    ) -> Result<u64, ErasureUnconfirmed> {
        self.erase(None, issuer, subject, held, wait)
    }

    /// [`AuditHandle::erase_subject_unless_held`] for the approval of
    /// request `request`: the trail records, after the erasure's own records
    /// and durable with them, that it was made for that request
    /// ([`engram_audit::ERASURE_MADE_FOR`]), so an approval of the request
    /// after a restart learns that it ran ([`AuditHandle::erasure_made_for`])
    /// and erases nothing again (L-1706); a chain a crash cut short holds
    /// that record only with every record of the erasure. Only an erasure the
    /// trail makes is recorded so — one that unlinked nothing among them —
    /// never one it refused, which erased nothing. One made whose record
    /// could not be appended is [`ErasureUnconfirmed::Unconfirmed`].
    pub fn erase_subject_for(
        &self,
        request: &str,
        issuer: &str,
        subject: &str,
        held: &BTreeSet<Realm>,
        wait: Duration,
    ) -> Result<u64, ErasureUnconfirmed> {
        self.erase(Some(request), issuer, subject, held, wait)
    }

    fn erase(
        &self,
        request: Option<&str>,
        issuer: &str,
        subject: &str,
        held: &BTreeSet<Realm>,
        wait: Duration,
    ) -> Result<u64, ErasureUnconfirmed> {
        let (done, answer) = channel();
        let erase = Erase {
            issuer: issuer.to_string(),
            subject: subject.to_string(),
            at_ms: crate::unix_ms(),
            request: request.map(str::to_string),
            held: held.clone(),
            done,
        };
        if self.tx.try_send(Cmd::Erase(erase)).is_err() {
            counters::DURABLE_REFUSED.fetch_add(1, Ordering::Relaxed);
            return Err(ErasureUnconfirmed::NotTaken);
        }
        match answer.recv_timeout(wait) {
            Ok(Ok(n)) => Ok(n),
            Ok(Err(NotErased::Held(realm))) => Err(ErasureUnconfirmed::Held(realm)),
            Ok(Err(NotErased::Unnoted(why))) => {
                counters::DURABLE_REFUSED.fetch_add(1, Ordering::Relaxed);
                Err(ErasureUnconfirmed::Unnoted(why))
            }
            Ok(Err(NotErased::Unwritable(why))) => {
                counters::DURABLE_REFUSED.fetch_add(1, Ordering::Relaxed);
                Err(ErasureUnconfirmed::Unwritable(why))
            }
            Ok(Err(NotErased::Unsynced(why))) => {
                counters::DURABLE_REFUSED.fetch_add(1, Ordering::Relaxed);
                Err(ErasureUnconfirmed::Unsynced(why))
            }
            Ok(Err(NotErased::Unattested(why))) => {
                counters::DURABLE_REFUSED.fetch_add(1, Ordering::Relaxed);
                Err(ErasureUnconfirmed::Unattested(why))
            }
            _ => {
                counters::DURABLE_REFUSED.fetch_add(1, Ordering::Relaxed);
                Err(ErasureUnconfirmed::Unconfirmed)
            }
        }
    }

    /// The realms under a legal hold — the trail's own, and `held`, the
    /// ones the security catalogue keeps — whose records may name `subject`
    /// of `issuer`, by what the subject table holds of it
    /// ([`engram_audit::AuditLog::held_naming`]). An erasure waits while any
    /// does (the owner's decision of 2026-10-17). Answered once the records
    /// sent before the question are taken; `Err` when the trail did not take
    /// it, or did not answer within `wait`, and whether a hold keeps the
    /// subject's records is not known. As an erasure, an administrative
    /// statement's engine worker sends it, so a full channel refuses at
    /// once.
    pub fn holds_naming(
        &self,
        issuer: &str,
        subject: &str,
        held: &BTreeSet<Realm>,
        wait: Duration,
    ) -> Result<Vec<Realm>, AuditUnavailable> {
        let (done, answer) = channel();
        let ask = Ask::HoldsNaming {
            issuer: issuer.to_string(),
            subject: subject.to_string(),
            held: held.clone(),
            done,
        };
        if self.tx.try_send(Cmd::Ask(ask)).is_err() {
            return Err(AuditUnavailable);
        }
        answer.recv_timeout(wait).map_err(|_| AuditUnavailable)
    }

    /// Whether the chain records that an erasure was made for request
    /// `request` at or after `since_ms` ([`AuditHandle::erase_subject_for`]):
    /// asked by an approval of a request a restart found listed, which may
    /// have run before the restart and been left listed (L-1706). Answered
    /// once the records sent before the question are taken, from the chain
    /// the trail keeps, its privileged records alone opened; `Err` when the
    /// trail did not take the question, did not answer within `wait`, or
    /// could not open a record, and whether the erasure was made is not
    /// known. As an erasure, an administrative statement's engine worker
    /// sends it, so a full channel refuses at once.
    pub fn erasure_made_for(&self, request: &str, since_ms: u64, wait: Duration) -> Result<bool, AuditUnavailable> {
        let (done, answer) = channel();
        let ask = Ask::ErasureMade {
            request: request.to_string(),
            since_ms,
            done,
        };
        if self.tx.try_send(Cmd::Ask(ask)).is_err() {
            return Err(AuditUnavailable);
        }
        match answer.recv_timeout(wait) {
            Ok(Ok(made)) => Ok(made),
            _ => Err(AuditUnavailable),
        }
    }

    /// Whether records are being taken: under `fail_open` always; under
    /// `fail_closed`, not from a refused record until the thread has drained
    /// its channel onto disk. One atomic load.
    pub fn available(&self) -> bool {
        self.policy == FullPolicy::FailOpen || !self.refusing.load(Ordering::Acquire)
    }

    /// Whether a ticket that did not resolve durable withholds its reply.
    pub fn fail_closed(&self) -> bool {
        self.policy == FullPolicy::FailClosed
    }

    /// The bell this trail's thread rings each time it has answered tickets
    /// ([`Answered`]): what the audit-release thread waits on.
    pub(crate) fn answered(&self) -> Arc<Answered> {
        Arc::clone(&self.answered)
    }

    /// Stall the audit thread while the guard lives — for tests that need a
    /// full channel.
    #[doc(hidden)]
    pub fn pause(&self) -> std::sync::MutexGuard<'_, ()> {
        self.paused.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Fail the trail's next batch's fsync, as a disk refusing one would, so
    /// the chain's file refuses every write from then on (tests only:
    /// [`fault_before_sync`]) — for a test that reaches the trail through
    /// what holds its handle.
    #[cfg(test)]
    pub(crate) fn fail_next_sync(&self) {
        self.fail_sync.store(true, Ordering::SeqCst);
    }

    /// While `on`, cut every sync of the trail short before the chain's
    /// fsync, its file still taking writes (tests only: [`cut_short`]).
    #[cfg(test)]
    pub(crate) fn cut_syncs_short(&self, on: bool) {
        self.cut_syncs_short.store(on, Ordering::SeqCst);
    }

    /// Refuse the record of the trail's next approved erasure that it was
    /// made for its request, as an append that fails would, the erasure
    /// itself made (tests only: [`fault_before_made_for`]).
    #[cfg(test)]
    pub(crate) fn fail_next_made_for(&self) {
        self.fail_made_for.store(true, Ordering::SeqCst);
    }

    /// Close the trail: once this is the last handle, the thread drains what
    /// is queued, makes it durable, beacons it and exits — releasing the
    /// chain, so another trail can open it. With other handles alive it only
    /// drops this one; [`close_every_trail`] stops a trail whoever holds it.
    pub fn close(self) {
        let thread = Arc::clone(&self.thread);
        drop(self);
        if Arc::strong_count(&thread) == 1 {
            if let Some(t) = thread.lock().unwrap_or_else(|e| e.into_inner()).take() {
                let _ = t.join();
            }
        }
    }

    /// Have `f` told when the chain's file refuses a write, with the
    /// failure's reason: once, on the trail's own thread, which goes on
    /// refusing records. The file is fail-stop, so a trail whose file refused
    /// one write takes none again; the server's boot hands this its fatal
    /// path, which poisons the database or stops the process (its
    /// [`crate::control::FatalPolicy`]), rather than serve on with every
    /// audited statement refused. `f` must return: it asks, and whatever it
    /// asks for runs elsewhere.
    pub fn on_log_refused(&self, f: impl Fn(&str) + Send + Sync + 'static) {
        *self.log_refused.lock().unwrap_or_else(|e| e.into_inner()) = Some(Arc::new(f));
    }

    /// Stop THIS trail, whoever else still holds a handle on it: what is
    /// queued is made durable, a beacon is published for it, and its thread
    /// ends — releasing the chain, so the same directory can be opened again
    /// in this process. `true` when the trail confirmed its beacon within
    /// `within`.
    ///
    /// [`close_every_trail`] does this for every trail in the process, which
    /// is right for a signal that ends the process and wrong for one
    /// database among several: closing one must not stop another's trail,
    /// whose statements would then be refused under `fail_closed`.
    ///
    /// A record offered to a stopped trail is refused, as after
    /// [`close_every_trail`]. A trail stopped here is no longer one of the
    /// process's: a later [`close_every_trail`] — the server binary's stop
    /// runs it after its database's close stopped that database's own trail
    /// — does not count it as one that failed to confirm a beacon. While
    /// this stop is under way, though, one that runs waits for it.
    pub fn stop(&self, within: Duration) -> bool {
        // Out of the list and counted under way in one step, so a close of
        // every trail that runs before this has its answer waits for it.
        let listed = {
            let mut trails = TRAILS.lock().unwrap_or_else(|e| e.into_inner());
            let mine = |t: &Weak<Channel>| std::ptr::eq(t.as_ptr(), Arc::as_ptr(&self.tx));
            let listed = trails.iter().any(mine);
            trails.retain(|t| t.strong_count() > 0 && !mine(t));
            if listed {
                lock(&STOPS).under_way += 1;
            }
            listed
        };
        let ended = |beaconed: bool| {
            if listed {
                stop_ended(beaconed);
            }
            beaconed
        };
        let deadline = std::time::Instant::now() + within;
        let (answer, answered) = channel();
        let mut cmd = Cmd::Stop(answer);
        let sent = loop {
            match self.tx.try_send(cmd) {
                Ok(()) => break true,
                Err(TrySendError::Full(back)) if std::time::Instant::now() < deadline => {
                    cmd = back;
                    std::thread::sleep(Duration::from_millis(1));
                }
                // Stopped already, or out of time: it confirms nothing.
                Err(_) => break false,
            }
        };
        let left = deadline.saturating_duration_since(std::time::Instant::now());
        let beaconed = sent && matches!(answered.recv_timeout(left), Ok(true));
        // The thread ends once it has answered: joined here, so the chain's
        // files are closed before the caller releases what guards them. One
        // that has NOT ended is left where it is — a join would wait on it
        // for as long as it is stuck, and the caller asked for a bound — and
        // `running` goes on saying so.
        let mut slot = self.thread.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(t) = slot.take() {
            while !t.is_finished() && std::time::Instant::now() < deadline {
                std::thread::sleep(Duration::from_millis(1));
            }
            if t.is_finished() {
                let _ = t.join();
            } else {
                *slot = Some(t);
            }
        }
        // Under way until joined, or left where it is at the bound: a thread
        // still in its last pass may still publish the beacon an exit would
        // cut off.
        ended(beaconed)
    }

    /// Whether the trail's thread has not been seen to end: it was never
    /// stopped, or a [`AuditHandle::stop`] ran out of time waiting for it.
    /// A caller about to release what the trail writes beside must not while
    /// this is true.
    pub fn running(&self) -> bool {
        self.thread.lock().unwrap_or_else(|e| e.into_inner()).is_some()
    }

    fn refuse(&self) -> Result<u64, AuditUnavailable> {
        counters::DURABLE_REFUSED.fetch_add(1, Ordering::Relaxed);
        self.refusing.store(true, Ordering::Release);
        match self.policy {
            FullPolicy::FailClosed => Err(AuditUnavailable),
            FullPolicy::FailOpen => Ok(u64::MAX),
        }
    }
}

thread_local! {
    /// The connection whose turn this thread is serving, while it serves one
    /// ([`OnConnection`]).
    static ON_CONNECTION: std::cell::Cell<Option<u64>> = const { std::cell::Cell::new(None) };
}

/// The connection a thread's key records name while this lives
/// ([`KeysOnTheTrail`]): set by an engine worker around each turn it serves a
/// connection — a socket's bytes, an in-process call — and carried to the
/// morsel threads a statement fans out to. Dropped, the thread names what it
/// named before. Boot, replay, compaction and the maintenance threads serve
/// no connection, and their key records name none.
pub(crate) struct OnConnection(Option<u64>);

impl OnConnection {
    /// This thread's key records name `connection` until the guard drops.
    pub(crate) fn enter(connection: Option<u64>) -> OnConnection {
        OnConnection(ON_CONNECTION.with(|c| c.replace(connection)))
    }

    /// The connection this thread's key records name now.
    pub(crate) fn current() -> Option<u64> {
        ON_CONNECTION.with(std::cell::Cell::get)
    }
}

impl Drop for OnConnection {
    fn drop(&mut self) {
        ON_CONNECTION.with(|c| c.set(self.0));
    }
}

/// The key ring's listener ([`KeyRing::tell`]): each key the ring makes,
/// and each it unwraps because it did not hold it, as a `key` record whose
/// op is `create` or `unwrap` — "who caused this key to be used" is the
/// question after a breach, so the record names the connection whose turn
/// caused it ([`OnConnection`]), whose session's records name who it is.
/// Filed under the realm whose key it is, the server's own keys under the
/// system realm, and charged to that realm's share, so a tenant whose keys
/// churn fills its own share and drops its own records, never another's.
///
/// Told on the thread that made or unwrapped the key — an engine worker,
/// perhaps under a store latch — so it never waits: a record with no room is
/// dropped as a lazy one is, and the loss reported on the next record the
/// trail writes. Nor does it wake the trail, but once in
/// [`KEY_RECORDS_A_WAKE`] records: the record is held aside for the trail's
/// next pass ([`LazyRoom::hold_aside`]), which takes it before anything sent
/// after it. Each sent on the channel, under key-cache churn each miss a
/// statement made while the trail waited paid that thread's wake (L-1136).
/// The audit key is not recorded: the trail makes and unwraps
/// it to open, and its opening is on it as its configuration record. The
/// trail's channel is held weakly, so a ring that outlives the trail keeps
/// it open for no one; and once the trail has stopped the ring is told so,
/// and holds what it makes for the next trail it is given, as it holds what
/// it makes before any trail is there.
struct KeysOnTheTrail {
    tx: Weak<Channel>,
    shares: Arc<Shares>,
    /// The part of the channel lazy events may hold, which a key record is.
    lazy_room: Arc<LazyRoom>,
    /// Whether records are charged to their shares at all
    /// ([`AuditHandle::aggregate`]): with it off, a key record is charged to
    /// none, as every other record then is.
    repeats: Arc<RepeatCounts>,
    losses: Arc<std::sync::Mutex<Losses>>,
}

impl KeysOnTheTrail {
    /// `n` records the trail never took, kept for the next record it writes
    /// to report, as [`AuditHandle::lazy`]'s are.
    fn dropped(&self, n: u64) {
        counters::LAZY_DROPPED.fetch_add(n, Ordering::Relaxed);
        let mut l = lock(&self.losses);
        if l.dropped == 0 {
            l.since = l.durable;
        }
        l.dropped += n;
    }
}

/// A step of telling the trail of a key record ([`KeysOnTheTrail::told_with`]),
/// in the order a record held aside reaches them: what the measurement of
/// where its time goes marks (L-1136).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum TellStep {
    /// The trail's channel upgraded from its weak handle.
    Upgraded,
    /// The record's realm and share chosen.
    Placed,
    /// Its place in the lazy events' part taken (a compare-and-swap).
    Roomed,
    /// Its realm's share of the channel taken (the shares' lock and map).
    Shared,
    /// The wall clock read.
    Clocked,
    /// The connection whose turn caused it read.
    Connected,
    /// Its event made on the telling thread, with the op's string: in the
    /// arm the compact record is measured against alone ([`KeyArm::Eager`]),
    /// where every record reached it before the record was made compact.
    Evented,
    /// The record assembled ([`KeyRecord`]), its event made by the trail's
    /// thread as its pass takes it; or, in [`KeyArm::Eager`], the whole
    /// message.
    Built,
    /// Held aside (the aside's lock and the record moved in), or handed
    /// back to be sent, as it makes a wake.
    HeldAside,
    /// Sent on the channel: a record that makes a wake, or every record in
    /// the arm that sends each.
    Sent,
}

impl TellStep {
    /// Every step, in order.
    #[cfg(test)]
    const ALL: [TellStep; 10] = [
        TellStep::Upgraded,
        TellStep::Placed,
        TellStep::Roomed,
        TellStep::Shared,
        TellStep::Clocked,
        TellStep::Connected,
        TellStep::Evented,
        TellStep::Built,
        TellStep::HeldAside,
        TellStep::Sent,
    ];
}

/// What a telling marks as it reaches each [`TellStep`]: nothing in the
/// server, whose telling takes the unit type and inlines every mark away; a
/// clock read each in the measurement of where the time goes.
trait TellSteps {
    /// The telling has reached `step`.
    fn reached(&mut self, step: TellStep);
}

impl TellSteps for () {
    #[inline]
    fn reached(&mut self, _step: TellStep) {}
}

impl KeysOnTheTrail {
    /// [`KeyEvents::told`], marking each step it reaches in `steps`: one
    /// telling, so the measurement that times each step of it times the
    /// telling the server runs, not a copy of it (L-1136).
    fn told_with(&self, event: KeyEvent, steps: &mut impl TellSteps) -> bool {
        let (op, id) = match event {
            KeyEvent::Created(id) => ("create", id),
            KeyEvent::Unwrapped(id) => ("unwrap", id),
        };
        if id.realm == engram_audit::AUDIT_KEY_REALM {
            return true;
        }
        let Some(tx) = self.tx.upgrade() else {
            return false;
        };
        steps.reached(TellStep::Upgraded);
        let realm = if crate::admin::reserved_realm(id.realm) { SYSTEM_REALM } else { id.realm };
        let share = self.repeats.aggregating.load(Ordering::Relaxed).then_some(AuditShare::Realm(realm));
        steps.reached(TellStep::Placed);
        // Its place in the lazy events' part held either way, as a lazy
        // event's is ([`LazyRoom::hold`]); refused for want of room only
        // while the trail shares its channel out.
        match share {
            Some(share) => {
                if !self.lazy_room.take() {
                    self.dropped(1);
                    return true;
                }
                steps.reached(TellStep::Roomed);
                if self.shares.take(share, true).is_none() {
                    self.lazy_room.release(1);
                    refused_at(share);
                    self.dropped(1);
                    return true;
                }
                steps.reached(TellStep::Shared);
            }
            None => self.lazy_room.hold(),
        }
        // Each in the order the record lists them, as its fields were read.
        // What it names, and no more: the trail's thread makes its event, the
        // op's string among it, as its pass takes it (`KeyRecord`).
        let at_ms = crate::unix_ms();
        steps.reached(TellStep::Clocked);
        let connection = OnConnection::current();
        steps.reached(TellStep::Connected);
        let record = KeyRecord {
            at_ms,
            op,
            id,
            realm,
            connection,
            share,
        };
        // One read of the arm, which every trail a server runs holds at
        // `Aside`.
        let arm = self.lazy_room.key_arm.load(Ordering::Relaxed);
        if arm == KeyArm::Eager as u8 {
            return self.told_eagerly(&tx, record, steps);
        }
        steps.reached(TellStep::Built);
        // Held aside, waking nothing, unless it makes a wake (or every record
        // is sent, the arm the aside is measured against).
        let record = if arm == KeyArm::Sent as u8 {
            record
        } else {
            match self.lazy_room.hold_aside(record) {
                Ok(None) => {
                    steps.reached(TellStep::HeldAside);
                    return true;
                }
                Ok(Some(record)) => {
                    steps.reached(TellStep::HeldAside);
                    record
                }
                // Stopped: the trail writes nothing again.
                Err(AsideClosed) => {
                    self.given_back(share);
                    return false;
                }
            }
        };
        let sent = tx.try_send(Cmd::Key(record));
        steps.reached(TellStep::Sent);
        self.sent(sent, share)
    }

    /// [`KeysOnTheTrail::told_with`] past the fields `r` names, in the arm
    /// the compact record is measured against ([`KeyArm::Eager`]): its
    /// message made here, on the telling thread — its event, and the op's
    /// string among it — and the whole message held aside, or sent as it
    /// makes a wake, as every trail did before the record held aside was made
    /// compact (L-1136). The steps it reaches are those the benchmark machine timed
    /// then. A measurement's alone.
    fn told_eagerly(&self, tx: &Channel, r: KeyRecord, steps: &mut impl TellSteps) -> bool {
        let event = AuditEvent::ring_key(r.op, r.id);
        steps.reached(TellStep::Evented);
        let m = Msg {
            at_ms: r.at_ms,
            realm: r.realm,
            actor: None,
            connection: r.connection,
            event,
            share: r.share,
            claim: None,
            done: None,
            act: None,
            offered_us: crate::mono_micros(),
        };
        steps.reached(TellStep::Built);
        let m = match self.lazy_room.hold_aside_whole(m) {
            Ok(None) => {
                steps.reached(TellStep::HeldAside);
                return true;
            }
            Ok(Some(m)) => {
                steps.reached(TellStep::HeldAside);
                m
            }
            // Stopped: the trail writes nothing again.
            Err(AsideClosed) => {
                self.given_back(r.share);
                return false;
            }
        };
        let sent = tx.try_send(Cmd::Record(m));
        steps.reached(TellStep::Sent);
        self.sent(sent, r.share)
    }

    /// The places a key record holds in the lazy events' part and its
    /// realm's share, given back: it reaches no trail.
    fn given_back(&self, share: Option<AuditShare>) {
        self.lazy_room.release(1);
        if let Some(share) = share {
            self.shares.release(share, 1);
        }
    }

    /// What a key record's send on the channel came to: `true` taken, or
    /// dropped for want of room and owed to the trail's next record; `false`
    /// once the trail has stopped, and it writes nothing again. Refused
    /// either way, it gives its places back.
    fn sent(&self, sent: Result<(), TrySendError<Cmd>>, share: Option<AuditShare>) -> bool {
        match sent {
            Ok(()) => true,
            Err(e) => {
                self.given_back(share);
                match e {
                    TrySendError::Full(_) => {
                        self.dropped(1);
                        true
                    }
                    TrySendError::Disconnected(_) => false,
                }
            }
        }
    }
}

impl KeyEvents for KeysOnTheTrail {
    /// `false` once the trail is gone — every handle on it dropped, or its
    /// thread stopped — having taken nothing: the ring holds the event for
    /// the next trail. Taken, or dropped for want of room and owed to the
    /// trail's next record, it is `true`.
    fn told(&self, event: KeyEvent) -> bool {
        self.told_with(event, &mut ())
    }

    fn missed(&self, n: u64) {
        self.dropped(n);
    }
}

fn secret_ref(r: &Reference) -> Result<SecretRef, String> {
    match r {
        Reference::File(p) => Ok(SecretRef::File(p.clone())),
        Reference::Env(n) => Ok(SecretRef::Env(n.clone())),
        Reference::Bao { path, field, .. } => Err(format!(
            "bao:{path}#{field}: the keystore's unlock material is read by the keystore itself, from a file or the environment — with OpenBao, set custodian = \"bao\" under [keys] instead"
        )),
        Reference::Held(_) => Err("the keystore's unlock material cannot be held in memory".into()),
    }
}

/// The keystore's unlock source, from the configuration's setting.
pub fn unlock_source(u: &UnlockSetting) -> Result<UnlockSource, String> {
    Ok(match u {
        UnlockSetting::File(p) => UnlockSource::File(p.clone()),
        UnlockSetting::Env(n) => UnlockSource::Env(n.clone()),
        UnlockSetting::Passphrase(r) => UnlockSource::Passphrase(secret_ref(r)?),
        UnlockSetting::Shares(rs) => {
            UnlockSource::Split(rs.iter().map(secret_ref).collect::<Result<_, _>>()?)
        }
        UnlockSetting::Remote => {
            return Err("OpenBao holds the root key: there is no keystore to unlock".into());
        }
    })
}

/// Refuse a boot that would have to create a keystore unlocked by shares:
/// `[keys]` with `unlock_shares` and no keystore file. The binary asks before
/// it takes the data directory's lock or binds, so the operator can run the
/// ceremony and boot again; [`open_keystore`] asks again for every other
/// caller.
pub fn no_split_keystore_at_boot(k: &KeySettings) -> Result<(), String> {
    if !matches!(k.unlock, UnlockSetting::Shares(_))
        || !matches!(k.custodian, KeyCustodian::Keystore)
        || k.keystore.exists()
    {
        return Ok(());
    }
    Err(format!(
        "there is no keystore at {}, and a keystore unlocked by shares is never created at boot: \
         its shares would reach this process's log. Create it once with `engram-server keystore \
         init --config FILE --split K/N --share-dir DIR`, which writes each share to a file of \
         its own in DIR; give each file to a different custodian, and deliver at least K of them \
         to the paths unlock_shares names before the next boot",
        k.keystore.display()
    ))
}

/// Open the keystore — or, on first boot, create it and say what must be kept,
/// never what the material is.
///
/// A split keystore is never created here. Its shares would have to leave the
/// process somehow, and at boot the only way out is stderr — which, wherever a
/// platform collects it, is one log holding every share, and split custody
/// with one custodian (the posture review's H9). `engram-server keystore init`
/// is the ceremony that creates one, writing each share to a file of its own.
pub fn open_keystore(k: &KeySettings, data_dir: Option<&Path>) -> Result<Keystore, String> {
    let source = unlock_source(&k.unlock)?;
    let data_dir = if k.allow_colocated_unlock {
        None
    } else {
        data_dir
    };
    if k.keystore.exists() {
        return Keystore::open(&k.keystore, &source, data_dir).map_err(|e| e.to_string());
    }
    no_split_keystore_at_boot(k)?;
    let rng = SystemKeyRng::new();
    let (ks, recovery) = Keystore::create(&k.keystore, &source, data_dir, &rng, CreateOptions::default())
        .map_err(|e| format!("creating the keystore at {}: {e}", k.keystore.display()))?;
    engram_observe::log_line!(
        "[engram-server] created the keystore at {}. BACK IT UP, separately from the data: with \
         its unlock material it is the only way back into anything sealed under it.",
        k.keystore.display()
    );
    match recovery {
        // Owner-only by mode on Unix and by access control list on Windows
        // (remediation plan M17); the line says so only where it is true.
        Recovery::UnlockKey(_) => engram_observe::log_line!(
            "[engram-server] its unlock key was written{} to the unlock file; keep that file off \
             the data's filesystem and back it up",
            if engram_keystore::OWNER_ONLY_FILES {
                ", owner-only,"
            } else {
                " (on this platform it takes what its directory gives)"
            }
        ),
        // Refused above; dropped unread if it ever were not.
        Recovery::Shares(_) => {
            return Err("a split keystore is created by `engram-server keystore init`, never at boot".into());
        }
        Recovery::Nothing => {}
    }
    Ok(ks)
}

/// What the boot report hands the audit trail.
pub struct BootReport {
    /// Where the configuration came from.
    pub source: String,
    /// Its digest.
    pub digest: String,
    /// The weakened defaults — each realm whose keys are held by a
    /// customer-held key the configuration no longer declares among them —
    /// as the boot printed them: the one list it reports.
    pub weakened: Vec<String>,
}

fn retention(a: &AuditSettings) -> Retention {
    let day = 24 * 3600 * 1000;
    Retention {
        default_ms: a.retention_days.saturating_mul(day),
        per_class: a
            .retention
            .iter()
            .filter_map(|(c, d)| EventClass::parse(c).map(|c| (c, d.saturating_mul(day))))
            .collect(),
    }
}

fn write_atomic(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    let tmp = path.with_extension("tmp");
    let written = std::fs::File::create(&tmp)
        .and_then(|mut f| {
            f.write_all(bytes)?;
            f.sync_all()
        })
        .and_then(|()| std::fs::rename(&tmp, path));
    if let Err(e) = written {
        // No copy is left beside the file: for a segment of the subject
        // table it holds identities a later erasure removes, and once the
        // segment has gone nothing writes that name again. One beside a
        // segment that this cannot remove, a start does.
        let _ = std::fs::remove_file(&tmp);
        return Err(e);
    }
    // Durable only once the directory is synced: a power loss could put back
    // the subject table from before an erasure, or an export cursor from
    // before records it already shipped (remediation plan M18).
    engram_log::sync_parent_dir(path)
}

/// The server's key ring: the keystore's custodian over a key table beside
/// the keystore (`<keystore>.table` — wrapped keys, useless without the
/// custodian). It holds the instance's own keys — the audit key, the
/// bookmark key — and, from step 8, every tenant's.
///
/// With `custodian = "bao"` the root is OpenBao Transit and no keystore file
/// exists; the table still lives at `<keystore>.table`. Every customer-held
/// key the file names is registered by name, and each realm is bound to the
/// custodian its current key was wrapped by — before the store opens, since
/// replaying the log needs every realm's keys.
pub fn open_ring(k: &KeySettings, data_dir: Option<&Path>) -> Result<Arc<KeyRing>, String> {
    ring_over(k, data_dir, true)
}

/// [`open_ring`], to serve from (`serving`), or to read the keys and write
/// nothing: a read-only table takes no lock — a verifier runs beside the
/// server that holds it — is never restored or settled, and refuses every
/// write.
fn ring_over(k: &KeySettings, data_dir: Option<&Path>, serving: bool) -> Result<Arc<KeyRing>, String> {
    let rng: Arc<dyn KeyRng> = Arc::new(SystemKeyRng::new());
    let (remote, tenants) = crate::bao::custodians(k)?;
    let default: Arc<dyn engram_crypto::Custodian> = match remote {
        Some(c) => c,
        // A server that rotates the root on a schedule keeps its keystore
        // open, unlock key and all, to write the new root as it serves
        // (remediation plan M25); one that does not lets go of it here.
        None if serving && k.root_rotation_days > 0 => {
            Arc::new(open_keystore(k, data_dir)?.into_rotating_custodian(Arc::clone(&rng)))
        }
        None => Arc::new(open_keystore(k, data_dir)?.custodian(Arc::clone(&rng))),
    };
    // Its owner's alone, as every directory made for keys is: with every key
    // in OpenBao no keystore was opened above, and the table is the first
    // thing here (remediation plan M17).
    if let Some(parent) = k.keystore.parent().filter(|p| !p.as_os_str().is_empty()) {
        engram_keystore::create_dir_owner_only(parent).map_err(|e| format!("{}: {e}", parent.display()))?;
    }
    // This process's alone while it is open: a second server, database or
    // tool over the same table is refused by name (remediation plan M19).
    let table_path = k.keystore.with_extension("table");
    let table = Arc::new(
        if serving {
            FileKeyTable::open(&table_path)
        } else {
            FileKeyTable::open_read_only(&table_path)
        }
        .map_err(|e| e.to_string())?,
    );
    // The data directories whose witness the table is held to: the one it
    // serves, or — told none, as a command with no `--data-dir` is — every
    // one whose witness the table records writing, where the directory is
    // still there (the P-keyring follow-up): a command that holds the table
    // and seals under it is held to the witness as a boot is, whether or not
    // it was told where it is.
    let witnessed: Vec<PathBuf> = match data_dir {
        Some(d) => vec![d.to_path_buf()],
        None if serving => table
            .witnesses()
            .iter()
            .filter_map(|w| w.parent().map(Path::to_path_buf))
            .filter(|d| d.is_dir())
            .collect(),
        None => Vec::new(),
    };
    let ring = KeyRing::new(
        default,
        Arc::clone(&table) as Arc<dyn KeyTable>,
        rng,
        KeyRingConfig {
            remote_ttl_ms: k
                .bao
                .as_ref()
                .map_or(KeyRingConfig::default().remote_ttl_ms, |b| b.verify_every_secs.saturating_mul(1000)),
            max_resident: k.max_resident_keys,
            // A table served over a data directory is held to its witness
            // there, and each reservation writes it too; one held to its
            // generation in OpenBao writes that too, a round trip away
            // (remediation plan L-1225). One held to neither still rewrites
            // the table, synced, at each reservation, and a tenant's sealers
            // draw on one pool however the table is held (L-1681).
            stream_block: if serving && matches!(k.custodian, KeyCustodian::Bao { .. }) {
                engram_keystore::table::ANCHORED_STREAM_BLOCK
            } else if witnessed.is_empty() {
                engram_keystore::table::UNWITNESSED_STREAM_BLOCK
            } else {
                engram_keystore::table::WITNESSED_STREAM_BLOCK
            },
        },
    );
    for t in tenants {
        ring.register(t);
    }
    let bound = ring.adopt_bindings().map_err(|e| format!("the key ring's custodians: {e}"))?;
    if !serving {
        return Ok(Arc::new(ring));
    }
    bindings_match_their_declarations(k, &ring, &bound)?;
    // A table put back with its ledger — a copy of the whole keys directory —
    // is found by the witness its data directory keeps (the R4 review's
    // F157.b), before anything below writes, and settled with the rest.
    for dir in &witnessed {
        let dir = dir.as_path();
        let found = crate::at_rest::witness_key_table(&ring, &table, dir)?;
        // The records of column generations made for a directory go with the
        // directory the table last wrote its witness in (L-1854).
        if let Some(said) = crate::at_rest::witnessed_records_said(dir, &found) {
            engram_observe::log_warn!("[engram-server] {said}");
        }
        match found {
            engram_keystore::table::Witnessed::Restored { table: at, witness } => engram_observe::log_warn!(
                "[engram-server] the key table at {} is at generation {at}, and the data directory {} records it \
                 written at generation {witness} ({}): the keys directory was put back from an older copy, the \
                 table's ledger with it. It is treated as a restored table",
                table_path.display(),
                dir.display(),
                crate::at_rest::KEY_TABLE_WITNESS
            ),
            // Removed, perhaps with a copy of the keys directory put back:
            // whoever can write both would remove it to hide the restore.
            engram_keystore::table::Witnessed::Removed { table: at } => engram_observe::log_warn!(
                "[engram-server] the key table at {} (generation {at}) records writing its witness in the data \
                 directory {} ({}), and the witness is gone: removed, perhaps with the keys directory put back \
                 from an older copy, which cannot be told. It is treated as a restored table, and the witness is \
                 written afresh",
                table_path.display(),
                dir.display(),
                crate::at_rest::KEY_TABLE_WITNESS
            ),
            engram_keystore::table::Witnessed::New
            | engram_keystore::table::Witnessed::Current
            | engram_keystore::table::Witnessed::Moved { .. }
            | engram_keystore::table::Witnessed::Copied { .. }
            | engram_keystore::table::Witnessed::Behind { .. } => {}
        }
    }
    // And, with OpenBao, the generation it records outside the host (L-1225):
    // a whole disk put back takes the witnesses with the keys directory.
    let anchored = crate::at_rest::hold_key_table_to_its_anchor(k, &table, &table_path)?;
    // A data directory restored from a backup came with keys that may be
    // older than the last ones its writer used, which nothing above shows
    // for a directory new to the table: its mark has the table taken as
    // restored, and settled with the rest below, unless OpenBao has just
    // shown it current (L-2613).
    for dir in &witnessed {
        crate::at_rest::honour_restore_owed(&table, &table_path, dir, anchored.as_ref())?;
    }
    // A realm under a customer-held key the configuration no longer declares
    // is served by no custodian: counted as the ring opens, and named by the
    // boot among its weakened defaults, in its log and on its audit record
    // (`undeclared_custodians`). Not refused: that would stop every other
    // tenant with it.
    let undeclared = ring
        .unregistered_custodians()
        .map_err(|e| format!("the key ring's custodians: {e}"))?;
    for _ in &undeclared {
        engram_observe::counted!("server.a realm's customer-held key is no longer declared");
    }
    // A realm a failed change of its keys left served with a key under
    // another key than the one it is bound to (L-1931): the failure's
    // refusal said so, and a restart forgets it, so the boot names it,
    // counted. Not refused: the realm is served where it is bound, and its
    // tenant's revocation still takes it offline.
    for line in keys_off_their_binding(&ring, &undeclared) {
        engram_observe::log_warn!("[engram-server] {line}");
    }
    // A shred or a column key's drop a crash or a failed custodian left
    // unfinished is finished here, before anything is served (remediation
    // plan NEW-8). It took effect at its record: its keys open nothing
    // already, so one that stops again is said and left for the next start,
    // never a refused boot — a custodian that is down must not keep every
    // other tenant from being served.
    match ring.resume_destruction(crate::unix_ms()) {
        Ok(resumed) => {
            for (realm, done) in &resumed.realms {
                match done {
                    Ok(n) => engram_observe::log_line!(
                        "[engram-server] finished the shred of realm {}, which a stop interrupted: its {n} key \
                         generation(s) are destroyed",
                        realm.0
                    ),
                    Err(e) => engram_observe::log_warn!(
                        "[engram-server] the shred of realm {} is recorded and nothing of it opens, but finishing it \
                         stopped again ({e}); the next start tries again",
                        realm.0
                    ),
                }
            }
            for (id, done) in &resumed.keys {
                if let Err(e) = done {
                    engram_observe::log_warn!(
                        "[engram-server] key {id} is recorded destroyed and opens nothing, but its tombstone could \
                         not be written ({e}); the next start tries again"
                    );
                }
            }
        }
        Err(e) => {
            return Err(format!(
                "the key table at {} could not say which destructions are unfinished: {e}",
                table_path.display()
            ));
        }
    }
    // A table put back from an older copy has its nonce-stream fences
    // rewound: every live realm moves to a fresh generation here, before
    // anything is sealed, with each realm's own custodian bound (M19). A
    // realm whose custodian does not answer is left on its closed fence —
    // its writes refused by name, the next start moving it — and every other
    // tenant is served, as with a shred that stops above.
    let settled = ring.settle_restore(crate::unix_ms()).map_err(|e| {
        format!(
            "the key table at {} was restored from an older copy, and its realms could not be \
             listed to move them to fresh keys before anything is sealed: {e}",
            table_path.display()
        )
    })?;
    let mut rotated = Vec::new();
    for (realm, moved) in settled {
        match moved {
            Ok(epoch) => rotated.push((realm, epoch)),
            Err(e) => engram_observe::log_warn!(
                "[engram-server] the key table at {} was restored from an older copy, and realm {} could \
                 not be moved to a fresh key generation ({e}): nothing more is sealed under its rewound \
                 key, so its writes are refused until a start moves it — the next start tries again. \
                 What was sealed before opens",
                table_path.display(),
                realm.0
            ),
        }
    }
    if !rotated.is_empty() {
        engram_observe::log_warn!(
            "[engram-server] the key table at {} is older than the last one this server wrote: it \
             was restored from an older copy. Its nonce-stream fences may be rewound, so every \
             key it holds seals nothing more, and {} live realm(s) moved to a fresh generation \
             before anything was sealed ({}). An encrypted column's key stays closed until it \
             is rotated (ROTATE COLUMN KEY), and each one is named once the catalogue is read. \
             Keys made after that copy was taken are not in it: \
             what was sealed under them does not open",
            k.keystore.with_extension("table").display(),
            rotated.len(),
            rotated
                .iter()
                .map(|(r, e)| format!("realm {} to generation {}", r.0, e.0))
                .collect::<Vec<_>>()
                .join(", ")
        );
    }
    Ok(Arc::new(ring))
}

/// Refuse to serve a realm under a customer-held key the configuration now
/// declares for another realm (remediation plan M11). Which key holds a
/// realm is recovered from the key table — from the key that wraps its
/// current generation — not from the configuration, so an edit that moves a
/// `[[keys.tenant]]` declaration to another realm leaves the realm under it,
/// and the key's tenant with the power to take a realm that is not its own
/// offline. Nothing is stranded by the refusal: declaring the key for its
/// realm again serves it, and `UNBIND REALM r KEYS` then takes the realm off
/// it before the key is declared for another.
fn bindings_match_their_declarations(k: &KeySettings, ring: &KeyRing, bound: &[Realm]) -> Result<(), String> {
    for realm in bound {
        let held_by = ring.custodian_name(*realm);
        let Some(t) = k.tenants.iter().find(|t| crate::bao::tenant_custodian(&t.name) == held_by) else {
            continue;
        };
        if t.realm != *realm {
            engram_observe::counted!("server.refused a customer-held key declared for another realm than the one it holds");
            return Err(format!(
                "realm {r}'s keys are held by the customer-held key {name:?} — the key table records it \
                 wrapping the realm's current generation — and [[keys.tenant]] {name:?} now declares it for \
                 realm {other}: a customer-held key holds the keys of its one realm. Declare it for realm {r} \
                 again to serve realm {r}, and take the realm off it with UNBIND REALM {r} KEYS before \
                 declaring it for another",
                r = realm.0,
                name = t.name,
                other = t.realm.0,
            ));
        }
    }
    Ok(())
}

/// Each realm whose keys are held by a custodian the configuration no longer
/// declares — a customer-held key whose `[[keys.tenant]]` was removed — by
/// name, among the boot's weakened defaults — its log and its audit record
/// (remediation plan M11, the R4 review's F184). Which key holds a realm is
/// read from the key table, so the realm stays under the key, and with nothing
/// to unwrap its keys it is not served, and no new key is made for it. The
/// boot is not refused for it, since that would stop every other tenant too.
pub fn undeclared_custodians(ring: &KeyRing) -> Vec<String> {
    match ring.unregistered_custodians() {
        Ok(held) => held.iter().map(|(realm, name)| undeclared(*realm, name)).collect(),
        Err(e) => vec![format!(
            "the key table could not be read to find a realm held by a key the configuration no longer \
             declares: {e}"
        )],
    }
}

/// Each realm with a key under another key than the one the realm is bound
/// to, by name, for the boot's log, each counted (L-1931): what a change of
/// the realm's keys that failed part way left, its put-back stopped once it
/// had moved the realm's current generation back (L-1898). The failure's
/// refusal named it and the change that moves it back, and a restart forgot
/// both: it binds the realm by its current generation
/// ([`KeyRing::adopt_bindings`]) and serves it there, the key still where
/// the failure left it — after a failed `UNBIND`, under the server's own
/// keys, which the tenant's revocation does not reach, though it still
/// takes the realm offline. Not refused: the realm is served where it is
/// bound. The realms of `undeclared`, held by a key the configuration no
/// longer declares, are left out, since the boot names them already
/// ([`undeclared_custodians`]). Read in one pass over the key table, in
/// memory, asking no custodian ([`KeyRing::realms_off_binding`]).
pub fn keys_off_their_binding(ring: &KeyRing, undeclared: &[(Realm, String)]) -> Vec<String> {
    let off = match ring.realms_off_binding() {
        Ok(off) => off,
        Err(e) => {
            return vec![format!(
                "the key table could not be read to find a realm with a key under another key than the one it is \
                 bound to: {e}"
            )];
        }
    };
    off.into_iter()
        .filter(|(realm, _)| !undeclared.iter().any(|(r, _)| r == realm))
        .map(|(realm, custodians)| {
            engram_observe::counted!("server.a realm with a key off its binding was named at a start");
            off_its_binding(realm, &ring.custodian_name(realm), &custodians)
        })
        .collect()
}

/// What [`keys_off_their_binding`] says of `realm`, bound to `bound`, with
/// keys under `custodians`: where they are, and the change that moves them
/// back — a `BIND` to the customer-held key the realm is bound to, or an
/// `UNBIND` of a realm on the server's own keys — which under dual control
/// is a request.
fn off_its_binding(realm: Realm, bound: &str, custodians: &BTreeSet<String>) -> String {
    let r = realm.0;
    let tenant = crate::bao::tenant_custodian("");
    let said = |c: &str| match c.strip_prefix(tenant.as_str()) {
        Some(name) => format!("the customer-held key {name:?}"),
        None => "the server's own keys".to_string(),
    };
    let under = custodians.iter().map(|c| said(c)).collect::<Vec<_>>().join(" and ");
    let back = match bound.strip_prefix(tenant.as_str()) {
        Some(name) => format!("BIND REALM {r} KEYS TO {name:?}"),
        None => format!("UNBIND REALM {r} KEYS"),
    };
    format!(
        "realm {r} is bound to {}, and a key of it is under {under}: a change of the realm's keys failed part way and \
         could not move that key back. The realm is served where it is bound; {back} moves the key back",
        said(bound)
    )
}

/// What [`undeclared_custodians`] says of one realm, held by `custodian`.
fn undeclared(realm: Realm, custodian: &str) -> String {
    let r = realm.0;
    match custodian.strip_prefix(crate::bao::tenant_custodian("").as_str()) {
        Some(name) => format!(
            "realm {r}'s keys are held by the customer-held key {name:?}, which the configuration no longer \
             declares under [[keys.tenant]]: nothing unwraps them, so the realm is not served, and no new key is \
             made for it, while every other realm is served. Declare it for realm {r} again to serve the realm"
        ),
        None => format!(
            "realm {r}'s keys are held by the key custodian {custodian:?}, which the configuration no longer \
             declares: nothing unwraps them, so the realm is not served, and no new key is made for it, while \
             every other realm is served. Configure that custodian again to serve the realm"
        ),
    }
}

/// Why the trail will not start over its chain, and the operator's way on.
///
/// The chain was left exactly as it was found — the refusal is taken over a
/// read of it — so what the operator inspects is the evidence itself.
fn refusal(a: &AuditPlace, e: &AuditError) -> String {
    let wal = a.dir.join("audit.wal");
    let beacons = match e {
        AuditError::Beacon(_) | AuditError::BeaconUnreadable(_) => {
            format!(" (beacons: {})", a.beacons.display())
        }
        _ => String::new(),
    };
    // The commands as this server's operator runs them: with the
    // configuration file it booted with or, booted without one, as the
    // built-in defaults place the trail — and the quarantine told the beacons
    // by name, since without a configuration it will not assume where they
    // are when it cannot find them.
    let (verify, quarantine) = match &a.config {
        Some(c) => {
            let c = format!(" --config {}", c.display());
            (c.clone(), c)
        }
        None => (String::new(), format!(" --beacons {}", a.beacons.display())),
    };
    match e {
        AuditError::Broken { .. }
        | AuditError::Unanchored { .. }
        | AuditError::Beacon(_)
        | AuditError::BeaconUnreadable(_) => format!(
            "{}{beacons}: {e}. Refusing to start over it, and nothing in it was changed. \
             `engram-server audit verify {dir}{verify}` reports what is wrong. Restore the chain \
             and its beacons from backup, or keep them as evidence and start a new chain with \
             `engram-server audit quarantine {dir}{quarantine}`.",
            wal.display(),
            dir = a.dir.display(),
        ),
        other => format!("{}: {other}", wal.display()),
    }
}

/// Whether the beacon file shares a filesystem with the chain. Each is judged
/// at the nearest of its ancestors that exists: on a first boot the beacon
/// file does not exist yet, and it will be created on that one's filesystem.
/// Compared as the keystore compares unlock material with the data — by the
/// platform's identity of the filesystem, so a UNC path or a mapped drive to
/// the chain's volume is the chain's volume — but through the plain
/// comparison, so the keystore's refusal of unlock material is not counted
/// for a beacon file.
fn beacons_beside_the_chain(place: &AuditPlace) -> bool {
    beacons_share_the_chains_filesystem(place).unwrap_or(false)
}

/// [`beacons_beside_the_chain`], with the comparison's failure kept: a path
/// with no ancestor that exists, or a filesystem the platform would not
/// identify.
fn beacons_share_the_chains_filesystem(place: &AuditPlace) -> std::io::Result<bool> {
    let existing = |p: &Path| {
        p.ancestors()
            .map(|a| if a.as_os_str().is_empty() { Path::new(".") } else { a })
            .find(|a| a.exists())
            .map(Path::to_path_buf)
            .ok_or_else(|| {
                std::io::Error::new(std::io::ErrorKind::NotFound, format!("{}: nothing of it exists", p.display()))
            })
    };
    engram_keystore::same_filesystem(&existing(&place.beacons)?, &existing(&place.dir)?)
}

/// Refuse, under `profile = "production"`, an audit trail whose beacons share
/// its chain's filesystem (the R4 review's F185) — the weakened default
/// [`beacons_weakened`] reports under the default profile. Found, not set:
/// asked before the data directory is locked
/// ([`SecurityConfig::check_data_dir`]) and at the boot, so a configuration
/// made in code is held to it as a file is. A comparison that fails refuses
/// too, since the profile does not take a weakening it cannot rule out.
pub(crate) fn beacons_under_the_profile(sec: &SecurityConfig) -> Result<(), ConfigError> {
    if sec.profile != Profile::Production {
        return Ok(());
    }
    let Some(place) = sec.audit_place() else {
        return Ok(());
    };
    let found = match beacons_share_the_chains_filesystem(&place) {
        Ok(false) => return Ok(()),
        Ok(true) => format!("shares a filesystem with the chain in {}", place.dir.display()),
        Err(e) => format!("cannot be told apart from the filesystem of the chain in {} ({e})", place.dir.display()),
    };
    Err(ConfigError::Invalid {
        detail: format!(
            "profile = \"production\" refuses audit.beacons: the beacon file {} {found} — a disk that loses \
             both loses the evidence of its own loss, and a writer who can cut the chain back can cut its \
             beacons to match. Set beacons under [audit] to a file on another filesystem, best one that can \
             only be appended to",
            place.beacons.display()
        ),
    })
}

/// The weakened default beacons on the chain's own filesystem are, when they
/// are: a disk that loses both loses the evidence of its own loss. The boot
/// puts it in its one list (remediation plan M33), so it is printed and on
/// the configuration's record together.
pub(crate) fn beacons_weakened(place: &AuditPlace) -> Option<String> {
    beacons_beside_the_chain(place).then(|| {
        format!(
            "audit.beacons {} shares a filesystem with the audit chain — a disk that loses both \
             loses the evidence of its own loss",
            place.beacons.display()
        )
    })
}

/// Whether the beacon file can be written, found out without changing it: an
/// existing file is opened for appending and nothing is written to it; for a
/// file not yet there, a probe beside it is created and removed.
fn beacons_writable(beacons: &Path) -> std::io::Result<()> {
    if beacons.exists() {
        return std::fs::OpenOptions::new().append(true).open(beacons).map(drop);
    }
    let mut name = beacons.file_name().unwrap_or_default().to_os_string();
    name.push(".probe");
    let probe = beacons.with_file_name(name);
    std::fs::File::create(&probe)?;
    std::fs::remove_file(&probe)
}

/// Start the audit trail in `place` over `ring`: the audit key and the chain;
/// refuse a chain that is damaged, cut short, rewritten, re-anchored or
/// without its beacons (see [`AuditLog::open`]), changing nothing in it;
/// record the effective configuration; start the thread and the exporters;
/// and be told of every key `ring` makes or unwraps from then on, and of
/// those it held from before ([`KeyRing::tell`]). No realm is under a legal
/// hold: [`start_holding`] starts one that is.
pub fn start(a: &AuditSettings, place: &AuditPlace, ring: Arc<KeyRing>, boot: BootReport) -> Result<AuditHandle, String> {
    start_holding(a, place, ring, boot, &BTreeSet::new())
}

/// [`start`], holding `holds` — the realms under a legal hold, as the
/// security catalogue keeps them (remediation plan M35) — from before the
/// trail's first rotation, and without recording them again.
pub fn start_holding(
    a: &AuditSettings,
    place: &AuditPlace,
    ring: Arc<KeyRing>,
    boot: BootReport,
    holds: &BTreeSet<Realm>,
) -> Result<AuditHandle, String> {
    let dir = &place.dir;
    std::fs::create_dir_all(dir).map_err(|e| format!("{}: {e}", dir.display()))?;
    // A new chain publishes a beacon as it is created, so the beacon file
    // must be writable where it is — a configuration directory mounted
    // read-only is the usual reason it is not — and the refusal names it
    // rather than the chain.
    beacons_writable(&place.beacons).map_err(|e| {
        format!(
            "the audit beacons {} cannot be written ({e}): set `beacons` under [audit] to a file \
             this server can write, on another filesystem from the chain in {}",
            place.beacons.display(),
            dir.display()
        )
    })?;
    let rng: Arc<dyn KeyRng> = Arc::new(SystemKeyRng::new());
    let cipher: Arc<dyn AuditCipher> = Arc::new(
        KeyRingCipher::new(Arc::clone(&ring), crate::unix_ms()).map_err(|e| format!("the audit key: {e}"))?,
    );
    // Each tenant's identities in the table, for the gates of a login and a
    // grant (L-962): filled from the table as it opens.
    let roll = SubjectRoll::new(a.subjects_per_tenant);
    let (subjects, mut table) = TableFiles::open(dir, cipher.as_ref())?;
    let mut log = AuditLog::open(
        &dir.join("audit.wal"),
        Arc::clone(&cipher),
        Arc::clone(&rng),
        retention(a),
        Box::new(TimedBeacons(FileBeacons::new(&place.beacons))),
        a.beacon_every,
    )
    .map_err(|e| refusal(place, &e))?
    .with_subjects(subjects.with_roll(Arc::clone(&roll)))
    .with_beacon_interval_ms(a.beacon_interval_secs.saturating_mul(1000))
    .with_holds(holds.iter().copied());
    let configured = log
        .record(
            crate::unix_ms(),
            Realm(0),
            None,
            None,
            AuditEvent::config(boot.source, boot.digest, boot.weakened),
        )
        .map_err(|e| e.to_string())?;
    // An erasure a crash cut short between its records and the subject
    // table's write is finished here, before the server serves: the trail
    // takes no record before it but this start's configuration record.
    let configured = match finish_erasures(&mut log, dir, &mut table, cipher.as_ref())? {
        0 => configured,
        _ => log.len().saturating_sub(1),
    };

    let subjects_mode = match a.export_subjects {
        ExportSubjects::Resolved => SubjectExport::Resolved,
        ExportSubjects::Pseudonymous => SubjectExport::Pseudonymous,
    };
    let mut exporters = Vec::new();
    for (i, t) in a.export.iter().enumerate() {
        exporters.push(Exporter::new(
            t,
            dir.join(format!("export-{i}.cursor")),
            a.export_outage_secs.saturating_mul(1000),
        )?);
    }
    // Bounded by the queue and the places, which grow with the tenants
    // served (L-1179).
    let (tx, rx) = channel();
    let shares = Arc::new(Shares::new(a.queue));
    let tx = Arc::new(Channel::new(tx, Arc::clone(&shares)));
    {
        let mut trails = TRAILS.lock().unwrap_or_else(|e| e.into_inner());
        trails.retain(|t| t.strong_count() > 0);
        trails.push(Arc::downgrade(&tx));
    }
    let dir = dir.clone();
    let refusing = Arc::new(AtomicBool::new(false));
    let paused = Arc::new(std::sync::Mutex::new(()));
    let lazy_room = Arc::new(LazyRoom::new(a.queue));
    let repeats = Arc::new(RepeatCounts::new());
    let log_refused: Arc<LogRefused> = Arc::default();
    let losses = Arc::new(std::sync::Mutex::new(Losses {
        durable: configured,
        dropped: 0,
        since: configured,
        after_stop: 0,
    }));
    let answered: Arc<Answered> = Arc::default();
    let sync_delay: Arc<SyncDelay> = Arc::default();
    #[cfg(test)]
    let fail_sync: Arc<AtomicBool> = Arc::default();
    #[cfg(test)]
    let cut_syncs_short: Arc<AtomicBool> = Arc::default();
    #[cfg(test)]
    let fail_made_for: Arc<AtomicBool> = Arc::default();
    let state = Health {
        refusing: Arc::clone(&refusing),
        paused: Arc::clone(&paused),
        queue: a.queue,
        shares: Arc::clone(&shares),
        lazy_room: Arc::clone(&lazy_room),
        repeats: Arc::clone(&repeats),
        log_refused: Arc::clone(&log_refused),
        losses: Arc::clone(&losses),
        answered: Arc::clone(&answered),
        sync_delay: Arc::clone(&sync_delay),
        fail_open: a.full_policy == FullPolicy::FailOpen,
        rotate_every_ms: a.rotation_interval_secs.saturating_mul(1000),
        unsent_max_mb: a.export_unsent_max_mb,
        #[cfg(test)]
        fail_sync: Arc::clone(&fail_sync),
        #[cfg(test)]
        fail_beacon: Arc::default(),
        #[cfg(test)]
        cut_syncs_short: Arc::clone(&cut_syncs_short),
        #[cfg(test)]
        fail_made_for: Arc::clone(&fail_made_for),
        #[cfg(test)]
        table_writes: Arc::default(),
        #[cfg(test)]
        table_bytes: Arc::default(),
        #[cfg(test)]
        table_most: Arc::default(),
        #[cfg(test)]
        batches: Arc::default(),
    };
    let thread = std::thread::Builder::new()
        .name("audit".into())
        .spawn(move || run(log, rx, cipher, exporters, subjects_mode, table, dir, state))
        .map_err(|e| e.to_string())?;
    // Told once the thread is there to take it: of what the ring held from
    // before — the store's opening and its log's replay — and then of each
    // key as it is made or unwrapped.
    ring.tell(Arc::new(KeysOnTheTrail {
        tx: Arc::downgrade(&tx),
        shares: Arc::clone(&shares),
        lazy_room: Arc::clone(&lazy_room),
        repeats: Arc::clone(&repeats),
        losses: Arc::clone(&losses),
    }));
    Ok(AuditHandle {
        tx,
        policy: a.full_policy,
        refusing,
        paused,
        thread: Arc::new(std::sync::Mutex::new(Some(thread))),
        shares,
        lazy_room,
        repeats,
        log_refused,
        losses,
        answered,
        sync_delay,
        roll,
        #[cfg(test)]
        fail_sync,
        #[cfg(test)]
        cut_syncs_short,
        #[cfg(test)]
        fail_made_for,
    })
}

/// What the audit thread shares with its handles.
struct Health {
    refusing: Arc<AtomicBool>,
    paused: Arc<std::sync::Mutex<()>>,
    queue: usize,
    /// Released as the records holding them are made durable.
    shares: Arc<Shares>,
    /// Released as each lazy event is taken off the channel.
    lazy_room: Arc<LazyRoom>,
    /// Written out as their intervals end.
    repeats: Arc<RepeatCounts>,
    /// Told, once, when the chain's file refuses a write.
    log_refused: Arc<LogRefused>,
    /// Handed to the next record written, and told what is durable.
    losses: Arc<std::sync::Mutex<Losses>>,
    /// Rung once each pass's tickets are answered.
    answered: Arc<Answered>,
    /// A slow disk a measurement asked for, before each batch's fsync and
    /// each step of the trail's own files.
    sync_delay: Arc<SyncDelay>,
    /// Whether a caller goes on without a record the trail never wrote.
    fail_open: bool,
    /// How often the trail drops what is past its retention
    /// (`[audit] rotation_interval_secs`).
    rotate_every_ms: u64,
    /// The MiB of the chain that may wait past their retention for an export
    /// (`[audit] export_unsent_max_mb`), where the setting says.
    unsent_max_mb: Option<u64>,
    /// Fail the next batch's fsync, as a disk refusing one would (tests
    /// only: [`fault_before_sync`]).
    #[cfg(test)]
    fail_sync: Arc<AtomicBool>,
    /// Fail the chain's file just before the clock's next beacon, outside
    /// any batch (tests only: [`fault_before_beacon`]).
    #[cfg(test)]
    fail_beacon: Arc<AtomicBool>,
    /// While set, cut every sync short before the chain's fsync (tests
    /// only: [`cut_short`]).
    #[cfg(test)]
    cut_syncs_short: Arc<AtomicBool>,
    /// Refuse the next record that an erasure was made for its request, as
    /// an append that fails would (tests only: [`fault_before_made_for`]).
    #[cfg(test)]
    fail_made_for: Arc<AtomicBool>,
    /// The subject table's writes to disk (tests only), counted as each
    /// lands.
    #[cfg(test)]
    table_writes: Arc<AtomicU64>,
    /// The bytes those writes carried (tests only): what a pass that
    /// changes the table costs it.
    #[cfg(test)]
    table_bytes: Arc<AtomicU64>,
    /// The most bytes one write of the table carried (tests only): what one
    /// pass may cost it at worst.
    #[cfg(test)]
    table_most: Arc<AtomicU64>,
    /// The batches this thread appended and synced (tests only), counted
    /// with the process-wide [`counters::BATCHES`] in
    /// [`count_synced_batch`]: a test reads its own trail's, where every
    /// other test's trail moves the process's.
    #[cfg(test)]
    batches: Arc<AtomicU64>,
}

/// A batch the audit thread appended and synced, counted: one fsync of the
/// chain, shared by the `records` it made durable (security plan P6). Called
/// only once the sync succeeded, since a failed sync made nothing durable and
/// cost no fsync. The trail's own count (tests only) moves here with
/// `engram_audit_batches_total`, never beside it, so the test that reads it
/// reads what the metric counts.
fn count_synced_batch(health: &Health, records: u64) {
    counters::BATCHES.fetch_add(1, Ordering::Relaxed);
    counters::RECORDS.fetch_add(records, Ordering::Relaxed);
    #[cfg(test)]
    health.batches.fetch_add(1, Ordering::Relaxed);
    #[cfg(not(test))]
    let _ = health;
}

/// The beacons `log` published since the count stood at `seen`, counted
/// (`engram_audit_beacons_total`), each one fsync of the beacons file. Called
/// after a batch's sync before its replies go out, so a reader of the metrics
/// who has a reply has its beacon counted too, and after each step of a pass
/// that can publish one outside a batch.
fn count_beacons(log: &AuditLog, seen: &mut u64) {
    let published = log.beacons_published();
    counters::BEACONS.fetch_add(published.saturating_sub(*seen), Ordering::Relaxed);
    *seen = published;
}

/// A disk refusing this batch's fsync, injected (tests only; nothing
/// otherwise): the chain's file is failed as a refused fsync fails it, so
/// the sync about to run and every write after it are refused.
#[cfg(test)]
fn fault_before_sync(health: &Health, log: &mut AuditLog) {
    if health.fail_sync.swap(false, Ordering::SeqCst) {
        log.fail_sink("injected: the disk refused an fsync");
    }
}

#[cfg(not(test))]
fn fault_before_sync(_: &Health, _: &mut AuditLog) {}

/// A sync cut short before the chain's fsync, injected (tests only; nothing
/// otherwise): what a record of the parties the subject table let go that
/// cannot be sealed does to [`AuditLog::sync`] and
/// [`AuditLog::make_durable`]. The records appended stay past
/// [`AuditLog::durable_len`], and the chain's file still takes writes.
#[cfg(test)]
fn cut_short(health: &Health) -> Result<(), AuditError> {
    if health.cut_syncs_short.load(Ordering::SeqCst) {
        return Err(AuditError::Io("injected: the sync was cut short before the chain's fsync".into()));
    }
    Ok(())
}

#[cfg(not(test))]
fn cut_short(_: &Health) -> Result<(), AuditError> {
    Ok(())
}

/// Make the records appended so far durable for the writer of the subject
/// table, which takes an erasure, or a party let go for room, only once the
/// records that explain it are on the disk ([`TableFiles::save`]): what the
/// table let go recorded first, then one fsync of the chain, with no beacon
/// ([`AuditLog::make_durable`]). Whether they are now. A chain whose file
/// refuses every write makes nothing durable again, and is not asked.
fn made_durable(log: &mut AuditLog, health: &Health) -> bool {
    if log.sink_failed().is_some() {
        return false;
    }
    let before = log.len();
    if cut_short(health).and_then(|()| log.make_durable()).is_err() {
        return false;
    }
    // One fsync, shared by what the subject table let go.
    count_synced_batch(health, log.len() - before);
    true
}

/// A slow disk a measurement asked for ([`AuditHandle::delay_syncs`]): this
/// batch's fsync, of the chain up to `through`, waits that long first, its
/// records holding their shares meanwhile, as they do while a slow disk
/// syncs them. Nothing otherwise.
fn slow_disk(health: &Health, through: u64) {
    let delay = lock(&health.sync_delay.sync).clone();
    if let Some(d) = delay {
        std::thread::sleep(d(through));
    }
}

/// A slow disk under the trail's own files a test asked for
/// ([`AuditHandle::delay_files`]): `step`, begun, waits that long first, as
/// its writes would on a slow disk. Nothing otherwise.
fn slow_files(health: &Health, step: TrailStep) {
    let delay = lock(&health.sync_delay.files).clone();
    if let Some(d) = delay {
        std::thread::sleep(d(step.name()));
    }
}

/// A disk refusing the clock beacon's fsync, injected (tests only; nothing
/// otherwise): the chain's file is failed between batches, as a quiet
/// trail's is when its beacon is the first sync to reach a failing disk.
#[cfg(test)]
fn fault_before_beacon(health: &Health, log: &mut AuditLog) {
    if health.fail_beacon.swap(false, Ordering::SeqCst) {
        log.fail_sink("injected: the disk refused the clock beacon's fsync");
    }
}

#[cfg(not(test))]
fn fault_before_beacon(_: &Health, _: &mut AuditLog) {}

/// A write of `bytes` of the subject table landed (tests only; nothing
/// otherwise).
#[cfg(test)]
fn table_written(health: &Health, bytes: usize) {
    health.table_bytes.fetch_add(bytes as u64, Ordering::Relaxed);
    health.table_most.fetch_max(bytes as u64, Ordering::Relaxed);
    health.table_writes.fetch_add(1, Ordering::Relaxed);
}

#[cfg(not(test))]
fn table_written(_: &Health, _: usize) {}

/// The subject table's segments, `subjects/` in the trail's directory
/// (L-1614): its keys and subjects, written as they change. Each segment is
/// a file of frames, each frame its length and then its bytes sealed under
/// the audit key ([`SEGMENT_BINDING`]). A pass appends what it minted as one
/// frame of the newest segment, one write and one fsync. An erasure writes
/// what the segment that held what it erased still holds again, whole, as a
/// segment of a number of its own (`.packed`): one frame, which names the
/// segments it takes the place of, and those go. A segment that erasures
/// left small is written together with the others that are (L-1738). So a
/// pass writes what it changed, an erasure about a segment, and the
/// segments stay about as many as what they hold fills. Written whole on
/// every pass that minted or erased a subject, the table cost that pass, on
/// the one thread every tenant's records wait on, as much as every tenant's
/// identities together: at the default limit, 10,000 tenants may hold 100
/// million, an 11 GB table, and encoding ten million took a second.
const SEGMENTS_DIR: &str = "subjects";

/// What the table was before its segments, `subjects.tbl` in the trail's
/// directory, sealed whole under [`SUBJECTS_BINDING`]: a start that finds
/// one moves it into segments before it serves, and removes it.
const WHOLE_TABLE_FILE: &str = "subjects.tbl";

/// What a frame of a segment of the subject table is sealed to under the
/// audit key, with the segment's number and the frame's place in it, so a
/// frame moved to another segment or another place does not open.
pub const SEGMENT_BINDING: &[u8] = b"engram-audit-subject-segment-v1";

/// How large a segment grows before the next pass's frame begins another,
/// and what segments written together hold at most: about what an erasure
/// writes again. A segment holds some 9,000 identities, so at 100 million
/// there are some 11,000 of them, every one read as the trail starts: the
/// table is held in memory, and a start reads it whole.
const SEGMENT_BYTES: u64 = 1 << 20;

/// What a segment must have room for to take a pass's frame: past this, it
/// begins another.
const SEGMENT_ROOM: u64 = 4 << 10;

/// What a segment written again holds less than to be written together with
/// the others that do (L-1738): half a segment. Every segment then holds at
/// least half what one may but the newest and one written together last, so
/// the segments a start reads are at most about twice as many as what they
/// hold fills, however much was erased.
const SEGMENT_SMALL: u64 = SEGMENT_BYTES / 2;

/// The record of the table's files, `table.index` in the trail's directory
/// (L-1741), sealed under [`INDEX_BINDING`]: the segments that are the
/// table's, the number the next takes, the segments others took the place of
/// whose files may not have gone yet, and the generation each realm's
/// parties' file was last written at by an erasure. Written by a start
/// before any segment or realm's parties ([`TableFiles::open`]), as each
/// segment begins, as segments are written whole or go — an emptied one's
/// before its file goes — and as an erasure writes parties; so a copy put
/// back — from a backup, or by someone who can write the disk — refuses the
/// start, naming it: a segment it does not name, below the next number,
/// which may hold identities erased since; a realm's parties of a
/// generation older than it names, which may hold parties erased since; and
/// segments or parties with no record beside them, which is then one
/// removed. No number a segment holding anything took is taken again, so no
/// copy of one that went opens as another. A copy put back with a record of
/// its own time is not told from the trail it was a copy of: the whole
/// directory's, an older record with older copies of the files it names, or
/// the record removed with every segment and realm's parties and a table
/// written whole (the 0.3.0 candidate's) put back in their place, which a
/// start takes for the upgrade from it. Whole-disk rollback is outside the
/// integrity threat model (D4), for the subject table as for the chain and
/// the key table.
const INDEX_FILE: &str = "table.index";

/// What the record of the table's files, [`INDEX_FILE`], is sealed to under
/// the audit key.
const INDEX_BINDING: &[u8] = b"engram-audit-subject-table-index-v1";

/// The subject table's parties, each realm's in a file of its own,
/// `parties/` in the trail's directory (L-1737): the server's realm's, the
/// sources and claimed principals of what came before a login, and each
/// tenant's, the sources of its own sessions whose credentials failed them.
/// A realm's file is written as its parties change, whole, and no other's
/// is: written whole, every realm's together, a change to one tenant's
/// parties wrote every tenant's again, some 1.1 GB at 10,000 tenants at
/// their bounds. Each is its generation and then its parties sealed under
/// the audit key, bound to its realm and its generation
/// ([`PARTY_FILE_BINDING`]); the generation moves as an erasure writes it.
const PARTY_DIR: &str = "parties";

/// What a realm's parties' file is sealed to under the audit key, with its
/// realm and its generation, so a realm's parties do not open as another's,
/// nor an older copy as the file it was.
const PARTY_FILE_BINDING: &[u8] = b"engram-audit-party-file-v1";

/// The subject table on disk: its keys and subjects in segments, written as
/// they change ([`SEGMENTS_DIR`]), its parties a realm a file, written as
/// [`PARTIES_WRITTEN_EVERY_MS`] says ([`PARTY_DIR`]), and the record of
/// both ([`INDEX_FILE`]).
struct TableFiles {
    /// The trail's directory.
    dir: PathBuf,
    /// The segments' directory.
    segments: PathBuf,
    /// The parties' directory.
    parties: PathBuf,
    /// The newest segment appended to, which a pass appends to. `None`
    /// before the first, and once it has gone.
    open: Option<Newest>,
    /// The number the next segment takes: no number below it is taken
    /// again, and the record names it past every segment begun.
    next: u32,
    /// Segments whose keys and subjects another holds now, whose files are
    /// still to go: tried again at every write, named in the record and in
    /// every segment written whole until they have gone.
    leaving: BTreeSet<u32>,
    /// Whether some of [`TableFiles::leaving`] held nothing when they were
    /// let go, so that no segment written whole names them as gone: the
    /// record must, before their files go (L-1741).
    unnamed: bool,
    /// The generation each realm's parties' file was last written at by an
    /// erasure, where that is not none.
    party_gens: BTreeMap<Realm, u32>,
    /// A new segment whose first frame an append left part written, and
    /// could not undo: removed before anything more is written, so no
    /// segment written whole takes its number beside it.
    torn_new: Option<u32>,
    /// A segment that held frames, whose append left part of one written
    /// and could not undo: written again whole before anything more is
    /// appended. While an erasure is held from the files, which writes no
    /// segment again, nothing is appended ([`TableFiles::write_minted`]):
    /// after the part written, a frame would be read as damage, and in a
    /// segment begun past it the part written would be.
    torn: Option<u32>,
    /// Whether the record on disk is behind what the files hold.
    dirty: bool,
    /// Whether the trail's directory is this build's: no table an earlier
    /// build wrote whole is in it, or the start moving one has removed it.
    moved: bool,
    /// When the parties were last written, by the trail's clock.
    parties_at: Option<u64>,
    /// The note of erasures the files may not hold yet ([`ERASURES_FILE`]),
    /// and whether it is on disk.
    erasing: PathBuf,
    noted: bool,
    /// How far the chain must be on the disk before the files take anything
    /// (L-1736): the end of an erasure's records that the pass's sync did
    /// not make durable ([`AuditLog::durable_len`], [`TableFiles::save`]).
    unsynced: Option<u64>,
    /// What the next append of a segment's frame meets (tests only).
    #[cfg(test)]
    fault: Option<SegmentFault>,
    /// The most realms' parties' files one save wrote (tests only).
    #[cfg(test)]
    most_party_files: usize,
}

/// A fault a test sets for the next append of a segment's frame (tests
/// only): a disk that takes part of the frame and refuses the rest.
#[cfg(test)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SegmentFault {
    /// Part of the frame reaches the disk, and the append fails.
    Torn,
    /// So, and undoing it fails too: the part written stays.
    Stuck,
    /// As [`SegmentFault::Stuck`], at the first append of a new segment's
    /// first frame alone.
    StuckNew,
    /// A crash as soon as a group of segments' files are removed: the pass
    /// stops there, and nothing more reaches the disk, the record of the
    /// table's files included ([`SegmentFault::Stopped`]).
    StopAfterRemoval,
    /// What [`SegmentFault::StopAfterRemoval`] leaves once it has struck:
    /// the record of the table's files is not written.
    Stopped,
}

/// The newest segment of the subject table, which a pass appends to: its
/// number, how many frames it holds, and its length.
type Newest = (u32, u32, u64);

/// The record of the table's files in the trail's directory `dir`
/// ([`INDEX_FILE`]), or `None` where none was written. One that does not open
/// under the audit key, or holds what this build does not write, is refused
/// by name. Its bytes are [`TableIndex`]'s, beside the table's other codecs
/// in `engram-audit`, where the fuzz target reads them.
fn read_index(dir: &Path, cipher: &dyn AuditCipher) -> Result<Option<TableIndex>, String> {
    let path = dir.join(INDEX_FILE);
    let sealed = match std::fs::read(&path) {
        Ok(b) => b,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(format!("{}: {e}", path.display())),
    };
    let plain = cipher
        .open(&sealed, INDEX_BINDING)
        .map_err(|e| format!("the audit subject table's record of its files, {}: {e}", path.display()))?;
    TableIndex::decode(&plain).map(Some).ok_or_else(|| {
        format!(
            "the audit subject table's record of its files, {}, holds what this server does not write",
            path.display()
        )
    })
}

/// A frame as a segment holds it: its length, and its sealed bytes.
fn framed(sealed: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(4 + sealed.len());
    out.extend_from_slice(&u32::try_from(sealed.len()).expect("a frame is far below 4 GiB").to_be_bytes());
    out.extend_from_slice(sealed);
    out
}

/// What frame `frame` of segment `segment` is sealed to.
fn segment_binding(segment: u32, frame: u32) -> Vec<u8> {
    let mut b = SEGMENT_BINDING.to_vec();
    b.extend_from_slice(&segment.to_be_bytes());
    b.extend_from_slice(&frame.to_be_bytes());
    b
}

/// What realm `realm`'s parties' file of generation `generation` is sealed to.
fn party_binding(realm: Realm, generation: u32) -> Vec<u8> {
    let mut b = PARTY_FILE_BINDING.to_vec();
    b.extend_from_slice(&realm.0.to_be_bytes());
    b.extend_from_slice(&generation.to_be_bytes());
    b
}

/// The segments in `dir`, by number, oldest first, and whether each was
/// written whole (`.packed`) rather than appended to (`.seg`); a write cut
/// short of one (`.tmp`) is left out. One number with both refuses by name:
/// this server takes each number once.
fn segment_files(dir: &Path) -> Result<Vec<(u32, PathBuf, bool)>, String> {
    let entries = match std::fs::read_dir(dir) {
        Ok(e) => e,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(e) => return Err(format!("{}: {e}", dir.display())),
    };
    let mut out = Vec::new();
    for e in entries {
        let path = e.map_err(|e| format!("{}: {e}", dir.display()))?.path();
        let name = path.file_name().and_then(|n| n.to_str());
        let numbered = |suffix: &str| {
            name.and_then(|n| n.strip_suffix(suffix)).and_then(|n| n.parse::<u32>().ok()).filter(|n| *n > 0)
        };
        if let Some(n) = numbered(".seg") {
            out.push((n, path, false));
        } else if let Some(n) = numbered(".packed") {
            out.push((n, path, true));
        }
    }
    out.sort();
    if let Some(w) = out.windows(2).find(|w| w[0].0 == w[1].0) {
        return Err(format!(
            "the audit subject table's segments {} and {} take one number: this server did not leave them so",
            w[0].1.display(),
            w[1].1.display()
        ));
    }
    Ok(out)
}

/// The subject table in a trail's directory `dir`, read as a start reads it
/// — its segments, or a table an earlier build wrote whole, and its parties
/// — writing nothing: for an operator's tool, or a test, beside a trail that
/// may be running. A frame a crash or a running trail left part written at
/// the end of the newest segment is passed over.
pub fn read_subject_table(dir: &Path, cipher: &dyn AuditCipher) -> Result<Subjects, String> {
    let (subjects, _) = read_table(dir, cipher, false)?;
    Ok(subjects)
}

/// What a start read of the table's files, beside the table.
struct ReadTable {
    /// The newest segment appended to, as `(number, frames, length)`.
    open: Option<Newest>,
    /// The number the next segment takes.
    next: u32,
    /// Read from a table an earlier build wrote whole, which no segment
    /// holds yet; and its parties so.
    from_whole: bool,
    parties_from_whole: bool,
    /// The record of the files, as found.
    index: Option<TableIndex>,
    /// The generation each realm's parties' file was found at, or the record
    /// names, where that is not none.
    party_gens: BTreeMap<Realm, u32>,
}

/// [`read_subject_table`], and what the start reads beside it; `repair`
/// truncates a frame a crash left part written, and removes segments others
/// took the place of, as a start does.
fn read_table(dir: &Path, cipher: &dyn AuditCipher, repair: bool) -> Result<(Subjects, ReadTable), String> {
    let index = read_index(dir, cipher)?;
    let record = index.clone().unwrap_or_else(TableIndex::none);
    let whole = dir.join(WHOLE_TABLE_FILE);
    let segments = dir.join(SEGMENTS_DIR);
    let index_path = dir.join(INDEX_FILE);
    if index.is_none() {
        // A start writes the record before any segment or realm's parties
        // (`TableFiles::open`), so files of either with none beside them are
        // the table's with the record removed (L-1741). Read without it,
        // nothing below is told from a copy put back — no segment is below
        // the next number, and no realm's parties older than the generation
        // it names — and a start would write a record that takes them in.
        if let Some(found) = written_after_the_record(dir)? {
            return Err(format!(
                "the audit subject table's {} is in the trail's directory {} with no record of the table's files, \
                 {}, beside it: a start writes that record before any segment or realm's parties, so it was removed, \
                 and without it a copy put back — a segment, or a realm's parties, from before an erasure — is not \
                 told from the table's own. Nothing was changed: put the record back, or move the table's segments \
                 ({}) and parties ({}) aside to serve with none of the pseudonyms they hold resolving",
                found.display(),
                dir.display(),
                index_path.display(),
                segments.display(),
                dir.join(PARTY_DIR).display()
            ));
        }
    }
    let mut subjects = Subjects::new();
    let mut read = ReadTable {
        open: None,
        next: record.next.max(1),
        from_whole: false,
        parties_from_whole: false,
        index: None,
        party_gens: BTreeMap::new(),
    };
    match std::fs::read(&whole) {
        Ok(b) => {
            if record.moved {
                return Err(format!(
                    "the audit subject table {} is beside segments in {} that this build has served, as its record \
                     {} says: it was put back, or a build that keeps the table whole (the 0.3.0 candidate) wrote it \
                     over this trail since, and moving it would remove every identity the segments hold. Both are \
                     left as they are: move {} aside to serve the segments, whose pseudonyms then resolve and the \
                     other build's do not",
                    whole.display(),
                    segments.display(),
                    index_path.display(),
                    whole.display()
                ));
            }
            let plain = cipher.open(&b, SUBJECTS_BINDING).map_err(|e| format!("the audit subject table: {e}"))?;
            subjects = Subjects::decode(&plain).map_err(|e| format!("the audit subject table: {e:?}"))?;
            // Segments beside it are a move into them that a stop cut short,
            // made again from it: it goes only once they hold it. A move
            // wrote a part of it, so segments that hold what it does not are
            // not one: a build that keeps the table whole, which reads no
            // segment, wrote it over a trail this build had served, and a
            // move would remove every identity they hold.
            let mut moved = Subjects::new();
            let found = read_segments(&segments, cipher, false, &mut moved, &record)?;
            read.next = read.next.max(found.next);
            if !subjects.holds_all_of(&moved) {
                return Err(format!(
                    "the audit subject table {} is beside segments of it in {} that hold identities it does not: \
                     they are not a move into segments a stop cut short, but a table this build served, which a \
                     build that keeps the table whole (the 0.3.0 candidate) has written over since, and moving it \
                     would remove every identity they hold. Both are left as they are: move {} aside to serve the \
                     segments, whose pseudonyms then resolve and the other build's do not",
                    whole.display(),
                    segments.display(),
                    whole.display()
                ));
            }
            read.from_whole = true;
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            let found = read_segments(&segments, cipher, repair, &mut subjects, &record)?;
            read.open = found.open;
            read.next = read.next.max(found.next);
        }
        Err(e) => return Err(format!("{}: {e}", whole.display())),
    }
    let legacy = dir.join(PARTIES_FILE);
    match std::fs::read(&legacy) {
        Ok(b) => {
            if record.moved {
                return Err(format!(
                    "the audit subject table's parties {} are beside a trail this build has served, as the table's \
                     record {} says, which keeps each realm's parties in {}: they were put back, or a build that keeps \
                     them whole (the 0.3.0 candidate) wrote them since. They are left as they are: move {} aside to \
                     serve",
                    legacy.display(),
                    index_path.display(),
                    dir.join(PARTY_DIR).display(),
                    legacy.display()
                ));
            }
            let plain = cipher
                .open(&b, PARTIES_BINDING)
                .map_err(|e| format!("the audit subject table's parties: {e}"))?;
            subjects
                .restore_parties(&plain)
                .map_err(|e| format!("the audit subject table's parties: {e:?}"))?;
            read.parties_from_whole = true;
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            read.party_gens = read_party_files(&dir.join(PARTY_DIR), cipher, &mut subjects, &record, &index_path)?;
        }
        Err(e) => return Err(format!("{}: {e}", legacy.display())),
    }
    read.index = index;
    Ok((subjects, read))
}

/// The first file of the subject table in the trail's directory `dir` that
/// this build writes only once the record of the table's files is on the
/// disk (L-1741): a segment, of either kind, or a realm's parties. `None`
/// when there is none.
fn written_after_the_record(dir: &Path) -> Result<Option<PathBuf>, String> {
    if let Some((_, path, _)) = segment_files(&dir.join(SEGMENTS_DIR))?.into_iter().next() {
        return Ok(Some(path));
    }
    let parties = dir.join(PARTY_DIR);
    let entries = match std::fs::read_dir(&parties) {
        Ok(e) => e,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(format!("{}: {e}", parties.display())),
    };
    for e in entries {
        let path = e.map_err(|e| format!("{}: {e}", parties.display()))?.path();
        if path.extension().is_some_and(|x| x == "pty") {
            return Ok(Some(path));
        }
    }
    Ok(None)
}

/// Read every realm's parties' file in `dir` into `subjects` (L-1737), and
/// say the generation each was found at, or `record` names, where that is not
/// none. A file of a generation older than the one `record` names is an older
/// copy put back, which may hold parties erased since, and refuses by name,
/// as one does that does not open under the audit key bound to its realm and
/// generation, or holds what no build writes.
fn read_party_files(
    dir: &Path,
    cipher: &dyn AuditCipher,
    subjects: &mut Subjects,
    record: &TableIndex,
    index_path: &Path,
) -> Result<BTreeMap<Realm, u32>, String> {
    let mut gens = record.party_gens.clone();
    let entries = match std::fs::read_dir(dir) {
        Ok(e) => e,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(gens),
        Err(e) => return Err(format!("{}: {e}", dir.display())),
    };
    let mut files = Vec::new();
    for e in entries {
        let path = e.map_err(|e| format!("{}: {e}", dir.display()))?.path();
        let realm = path
            .file_name()
            .and_then(|n| n.to_str())
            .and_then(|n| n.strip_suffix(".pty"))
            .and_then(|n| u32::from_str_radix(n, 16).ok());
        if let Some(realm) = realm {
            files.push((Realm(realm), path));
        }
    }
    files.sort();
    for (realm, path) in files {
        let b = std::fs::read(&path).map_err(|e| format!("{}: {e}", path.display()))?;
        let refused = |why: String| format!("the audit subject table's parties of realm {}, {}: {why}", realm.0, path.display());
        let Some((head, sealed)) = b.split_first_chunk::<4>() else {
            return Err(refused("too short to hold its generation".to_string()));
        };
        let generation = u32::from_be_bytes(*head);
        let recorded = record.party_gens.get(&realm).copied().unwrap_or(0);
        if generation < recorded {
            return Err(refused(format!(
                "they are of generation {generation}, older than the {recorded} the table's record {} names: an older copy put \
                 back, which may hold parties erased since. Remove it to serve, its realm's parties then not \
                 resolving",
                index_path.display()
            )));
        }
        let plain = cipher.open(sealed, &party_binding(realm, generation)).map_err(|e| refused(e.to_string()))?;
        subjects.restore_party_file(realm, &plain).map_err(|e| refused(format!("{e:?}")))?;
        if generation > 0 {
            gens.insert(realm, generation);
        }
    }
    Ok(gens)
}

/// What a start read of the segments.
struct FoundSegments {
    /// The newest segment appended to, as `(number, frames, length)`.
    open: Option<Newest>,
    /// The number the next segment takes, past every one found or named.
    next: u32,
}

/// Read the subject table's segments in `dir` into `subjects`, oldest
/// first, as `record` names them, and say which is the newest appended to.
///
/// A segment written whole since the record (`.packed`, a number it does
/// not name, at or past its next) names the segments it takes the place of,
/// as the record names those others took the place of whose files may not
/// have gone: they are not read, and with `repair` removed. A segment the
/// record does not name, below its next number, that none takes the place
/// of, is a copy put back, which may hold identities erased since (L-1741),
/// and refuses by name, as anything else does that the record says is not
/// the table's.
///
/// A frame a crash left part written at the end of the newest segment
/// appended to is passed over, and with `repair` cut off: one cut short, and
/// one whose bytes, or what follows them, are zeros — the file's length can
/// reach the disk before its bytes do, so a crash during a pass's append can
/// leave the frame's length and zeros, or zeros where its length was to be.
/// A last frame that does not open, with nothing but zeros after it, is one
/// of those. Anything else that does not open or decode is refused by name:
/// a frame with more than zeros after it, any damage in an older segment,
/// which no crash leaves, since a segment is synced whole before the next
/// begins, and any in a segment written whole, which a rename put in place
/// whole.
fn read_segments(
    dir: &Path,
    cipher: &dyn AuditCipher,
    repair: bool,
    subjects: &mut Subjects,
    record: &TableIndex,
) -> Result<FoundSegments, String> {
    let segments = segment_files(dir)?;
    let first_frame = |path: &Path, n: u32| -> Result<Vec<u8>, String> {
        let b = std::fs::read(path).map_err(|e| format!("{}: {e}", path.display()))?;
        let len = b.get(..4).map(|l| u32::from_be_bytes(l.try_into().expect("4")) as usize);
        let sealed = len.and_then(|len| b.get(4..4 + len)).ok_or_else(|| {
            format!(
                "the audit subject table's segment {}, written whole, ends part way through its frame: this server \
                 did not leave it so",
                path.display()
            )
        })?;
        cipher
            .open(sealed, &segment_binding(n, 0))
            .map_err(|e| format!("the audit subject table's segment {}, frame 0: {e}", path.display()))
    };
    // What segments written whole since the record take the place of, and
    // those it says others took the place of: not read.
    let mut superseded = record.leaving.clone();
    for (n, path, packed) in &segments {
        if *packed && !record.live.contains(n) && *n >= record.next {
            let plain = first_frame(path, *n)?;
            let replaced = Subjects::replaced_by(&plain)
                .map_err(|e| format!("the audit subject table's segment {}, frame 0: {e:?}", path.display()))?;
            superseded.extend(replaced);
        }
    }
    for (n, path, _) in &segments {
        // An empty file holds nothing to put back: a new segment's, which a
        // crash left before its first frame reached it.
        let empty = std::fs::metadata(path).is_ok_and(|m| m.len() == 0);
        if !empty && !superseded.contains(n) && !record.live.contains(n) && *n < record.next {
            return Err(format!(
                "the audit subject table's segment {} is not one the table's record {} names, and its number is below \
                 the next it takes ({}): it is an older copy put back, which may hold identities erased since. Remove \
                 it to serve",
                path.display(),
                dir.parent().unwrap_or(dir).join(INDEX_FILE).display(),
                record.next
            ));
        }
    }
    let newest = segments
        .iter()
        .filter(|(n, _, packed)| !packed && !superseded.contains(n))
        .map(|(n, _, _)| *n)
        .max();
    let mut open = None;
    let mut gone = Vec::new();
    let mut next = record.next.max(1);
    for (n, path, packed) in segments {
        next = next.max(n.saturating_add(1));
        if superseded.contains(&n) {
            gone.push(path);
            continue;
        }
        let b = std::fs::read(&path).map_err(|e| format!("{}: {e}", path.display()))?;
        let (mut at, mut frames) = (0usize, 0u32);
        while at < b.len() {
            let len = b.get(at..at + 4).map(|l| u32::from_be_bytes(l.try_into().expect("4")) as usize);
            let sealed = len.and_then(|len| b.get(at + 4..at + 4 + len));
            let opened = sealed.map(|s| cipher.open(s, &segment_binding(n, frames)));
            if let (Some(sealed), Some(Ok(plain))) = (sealed, &opened) {
                let named = |why: &str| {
                    format!("the audit subject table's segment {}, frame {frames}: {why}", path.display())
                };
                if packed && frames > 0 {
                    return Err(named("a segment written whole holds one frame: this server did not leave it so"));
                }
                let replaced = subjects.load_frame(n, plain).map_err(|e| named(&format!("{e:?}")))?;
                if packed && replaced.is_empty() {
                    return Err(named("a segment written whole names none it takes the place of"));
                }
                if !packed && !replaced.is_empty() {
                    return Err(named("a segment appended to names segments it takes the place of"));
                }
                next = replaced.iter().fold(next, |next, s| next.max(s.saturating_add(1)));
                at += 4 + sealed.len();
                frames += 1;
                continue;
            }
            // Not a whole frame that opens: torn, as a crash leaves the end
            // of the newest segment appended to, its subjects' pseudonyms not
            // resolving, or damage this server did not leave.
            let end = sealed.map_or(b.len(), |s| at + 4 + s.len());
            let torn = !packed && Some(n) == newest && b[end..].iter().all(|x| *x == 0);
            if !torn {
                return Err(match opened {
                    Some(Err(e)) => format!("the audit subject table's segment {}, frame {frames}: {e}", path.display()),
                    _ => format!(
                        "the audit subject table's segment {} ends part way through a frame, and it is not the \
                         newest: this server did not leave it so",
                        path.display()
                    ),
                });
            }
            if repair {
                let cut = std::fs::OpenOptions::new()
                    .write(true)
                    .open(&path)
                    .and_then(|f| f.set_len(at as u64).and_then(|()| f.sync_all()));
                cut.map_err(|e| format!("{}: cutting off a frame a crash left part written: {e}", path.display()))?;
                engram_observe::log_warn!(
                    "[engram-server] the audit subject table's segment {} ended in a frame a crash left part \
                     written, frame {frames}: it was cut off, and the pseudonyms it held do not resolve",
                    path.display()
                );
            }
            break;
        }
        if at == 0 && !packed {
            // Nothing in it: a new segment a crash left before its first
            // frame did, or that a start just cut back to nothing. It goes,
            // and its number with it.
            if repair {
                gone.push(path);
            }
            continue;
        }
        if Some(n) == newest {
            open = Some((n, frames, at as u64));
        }
    }
    let held: BTreeSet<u32> = subjects.segment_numbers().into_iter().collect();
    let missing: Vec<&u32> = record.live.iter().filter(|n| !held.contains(n) && !superseded.contains(n)).collect();
    if !missing.is_empty() {
        engram_observe::log_warn!(
            "[engram-server] the audit subject table's record names segments {missing:?} that are not in {}: the \
             pseudonyms they held do not resolve",
            dir.display()
        );
    }
    if repair && !gone.is_empty() {
        for path in &gone {
            for p in [path.with_extension("tmp"), path.clone()] {
                match std::fs::remove_file(&p) {
                    Err(e) if e.kind() != std::io::ErrorKind::NotFound => {
                        return Err(format!(
                            "{}: it is not the table's, another segment holding what it held or it holding nothing, \
                             and it could not be removed: {e}",
                            p.display()
                        ));
                    }
                    _ => {}
                }
            }
        }
        engram_log::sync_parent_dir(&gone[0]).map_err(|e| format!("{}: {e}", gone[0].display()))?;
    }
    subjects.loaded();
    Ok(FoundSegments { open, next })
}

/// Remove what writes cut short left in `dir` (`.tmp`): a copy of a
/// segment, or of a realm's parties, as it was to be, which may hold
/// identities or parties erased since, and whose name nothing writes again
/// once its file has gone. Refused by name when one cannot be removed.
fn remove_cut_short(dir: &Path) -> Result<(), String> {
    let entries = match std::fs::read_dir(dir) {
        Ok(e) => e,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(format!("{}: {e}", dir.display())),
    };
    let mut removed = None;
    for e in entries {
        let e = e.map_err(|e| format!("{}: {e}", dir.display()))?;
        let path = e.path();
        if path.extension().is_some_and(|x| x == "tmp") && e.file_type().is_ok_and(|t| t.is_file()) {
            std::fs::remove_file(&path).map_err(|e| {
                format!("{}: a write of it cut short left it, and it could not be removed: {e}", path.display())
            })?;
            removed = Some(path);
        }
    }
    if let Some(path) = removed {
        engram_log::sync_parent_dir(&path).map_err(|e| format!("{}: {e}", path.display()))?;
    }
    Ok(())
}

impl TableFiles {
    /// The files of a trail in `dir` that holds no segment yet.
    fn new(dir: &Path) -> TableFiles {
        let erasing = dir.join(ERASURES_FILE);
        TableFiles {
            dir: dir.to_path_buf(),
            segments: dir.join(SEGMENTS_DIR),
            parties: dir.join(PARTY_DIR),
            open: None,
            next: 1,
            leaving: BTreeSet::new(),
            unnamed: false,
            party_gens: BTreeMap::new(),
            torn_new: None,
            torn: None,
            dirty: false,
            moved: true,
            parties_at: None,
            // A note a start finished and could not remove goes once the
            // files are next written.
            noted: erasing.exists(),
            erasing,
            unsynced: None,
            #[cfg(test)]
            fault: None,
            #[cfg(test)]
            most_party_files: 0,
        }
    }

    /// The subject table in the trail's directory `dir`, as a start reads
    /// it, and its files. A frame a crash left part written is cut off, and
    /// what writes cut short left beside the files is removed. A table an
    /// earlier build wrote whole is moved into segments here, before the
    /// trail serves, its parties into a file a realm, and then removed: a
    /// start that cannot write them is refused, by name, and the table is
    /// left as it was. The record of the files is written before any file
    /// it names, where there is none — so a segment or a realm's parties
    /// with no record beside them is one put back with the record removed,
    /// which a start refuses (L-1741) — before what was written whole goes,
    /// and as the start leaves them; or the start is refused, by name.
    fn open(dir: &Path, cipher: &dyn AuditCipher) -> Result<(Subjects, TableFiles), String> {
        let (mut subjects, read) = read_table(dir, cipher, true)?;
        let mut files = TableFiles::new(dir);
        files.next = read.next;
        files.party_gens = read.party_gens;
        files.moved = !(read.from_whole || read.parties_from_whole);
        let path = dir.join(INDEX_FILE);
        let unwritten =
            |e: String| format!("the audit subject table's record of its files {} could not be written: {e}", path.display());
        if read.index.is_none() {
            files.dirty = true;
            files.commit(&subjects, cipher).map_err(unwritten)?;
        }
        if !read.from_whole {
            files.open = read.open;
            remove_cut_short(&files.segments)?;
        } else {
            match std::fs::remove_dir_all(&files.segments) {
                Err(e) if e.kind() != std::io::ErrorKind::NotFound => {
                    return Err(format!("{}: {e}", files.segments.display()));
                }
                _ => {}
            }
            let whole = dir.join(WHOLE_TABLE_FILE);
            files.write_subjects(&mut subjects, cipher).map_err(|e| {
                format!(
                    "the audit subject table {} could not be moved into segments in {}: {e}",
                    whole.display(),
                    files.segments.display()
                )
            })?;
        }
        if !read.parties_from_whole {
            remove_cut_short(&files.parties)?;
        } else {
            // A move a stop cut short left some: every realm's is written
            // again from the parties written whole.
            match std::fs::remove_dir_all(&files.parties) {
                Err(e) if e.kind() != std::io::ErrorKind::NotFound => {
                    return Err(format!("{}: {e}", files.parties.display()));
                }
                _ => {}
            }
            let legacy = dir.join(PARTIES_FILE);
            files.write_parties(&mut subjects, cipher, true, None, &mut || false).map_err(|e| {
                format!(
                    "the audit subject table's parties {} could not be moved into a file a realm in {}: {e}",
                    legacy.display(),
                    files.parties.display()
                )
            })?;
        }
        // What was written whole goes once what it held is in its place, and
        // the record names it there: a crash between leaves the segments and
        // the parties the move wrote beside a record, which a start reads as
        // the table's.
        if read.from_whole || read.parties_from_whole {
            files.dirty = true;
            files.commit(&subjects, cipher).map_err(unwritten)?;
        }
        for (moved, name) in [(read.from_whole, WHOLE_TABLE_FILE), (read.parties_from_whole, PARTIES_FILE)] {
            if moved {
                let path = dir.join(name);
                std::fs::remove_file(&path)
                    .and_then(|()| engram_log::sync_parent_dir(&path))
                    .map_err(|e| format!("{}: {e}", path.display()))?;
            }
        }
        files.moved = true;
        files.dirty = read.index.as_ref() != Some(&files.index_of(&subjects));
        files.commit(&subjects, cipher).map_err(unwritten)?;
        Ok((subjects, files))
    }

    fn segment_path(&self, n: u32) -> PathBuf {
        self.segments.join(format!("{n:08}.seg"))
    }

    /// Segment `n` written whole ([`Subjects::merged_frame`]).
    fn packed_path(&self, n: u32) -> PathBuf {
        self.segments.join(format!("{n:08}.packed"))
    }

    /// Realm `realm`'s parties' file.
    fn party_path(&self, realm: Realm) -> PathBuf {
        self.parties.join(format!("{:08x}.pty", realm.0))
    }

    /// The record of the files as they are, `t` the table they hold.
    fn index_of(&self, t: &Subjects) -> TableIndex {
        TableIndex {
            live: t.segment_numbers().into_iter().collect(),
            next: self.next,
            leaving: self.leaving.clone(),
            party_gens: self.party_gens.clone(),
            moved: self.moved,
        }
    }

    /// Write the record of the files ([`INDEX_FILE`]) where it is behind
    /// them, `t` the table they hold.
    fn commit(&mut self, t: &Subjects, cipher: &dyn AuditCipher) -> Result<(), String> {
        if !self.dirty {
            return Ok(());
        }
        #[cfg(test)]
        if self.fault == Some(SegmentFault::Stopped) {
            return Err("nothing more reaches the disk after the crash (a fault the test set)".to_string());
        }
        let path = self.dir.join(INDEX_FILE);
        let sealed = cipher.seal(&self.index_of(t).encode(), INDEX_BINDING).map_err(|e| e.to_string())?;
        write_atomic(&path, &sealed).map_err(|e| format!("{}: {e}", path.display()))?;
        self.dirty = false;
        self.unnamed = false;
        Ok(())
    }

    /// Write what the segments on disk do not hold of `t` as it holds it,
    /// and the record of the files where that changed: each group of
    /// segments to write again ([`Subjects::rewrites`]) as a segment of its
    /// own, written whole, whose number is the next, and the group's files
    /// removed, or the group's files removed alone when it holds nothing
    /// now; then what was minted, appended as frames of the newest segment,
    /// or of new ones once it is full, each segment's in one write and one
    /// fsync. The bytes written, before sealing. Refused at the first write
    /// that fails, and what was not written is tried again at the next. A
    /// segment begun has the record written at the end of the pass, naming
    /// a next number past it, and a group that holds nothing has it written
    /// before its files go, naming them gone (L-1741).
    ///
    /// An append that fails leaves its segment the newest, so a start cuts
    /// off whatever it left — never a segment that is not the newest, which
    /// a start refuses: the segment is cut back to where it was and synced,
    /// and the next frame goes on in it; failing that, one that held frames
    /// is written again whole before anything more is appended, and takes
    /// no more, and a new one is removed before anything more is written,
    /// its number the next segment's still.
    fn write_subjects(&mut self, t: &mut Subjects, cipher: &dyn AuditCipher) -> Result<usize, String> {
        self.write_subjects_as(t, cipher, false)
    }

    /// [`TableFiles::write_subjects`] while an erasure is held from the files
    /// (L-1821; [`TableFiles::save`]), its records not durable yet: what was
    /// minted, appended as there, and no segment written again, so the
    /// segments still hold what the erasure unlinked. A subject minted again
    /// since an erasure unlinked its entry from a segment waits for that
    /// segment to be written again ([`Subjects::unwritten_frame_held`]).
    /// Held whole, what was minted beside the erasure waited with it, and a
    /// chain's file that refuses every write, which makes nothing durable
    /// again, held it until the restart lost it, though its records may have
    /// reached the disk.
    fn write_minted(&mut self, t: &mut Subjects, cipher: &dyn AuditCipher) -> Result<usize, String> {
        self.write_subjects_as(t, cipher, true)
    }

    fn write_subjects_as(&mut self, t: &mut Subjects, cipher: &dyn AuditCipher, held: bool) -> Result<usize, String> {
        let written = self.write_segments(t, cipher, held);
        let recorded = self.commit(t, cipher);
        let wrote = written?;
        recorded?;
        Ok(wrote)
    }

    /// [`TableFiles::write_subjects`], but for the record; `held` as
    /// [`TableFiles::write_minted`] says.
    fn write_segments(&mut self, t: &mut Subjects, cipher: &dyn AuditCipher, held: bool) -> Result<usize, String> {
        if !t.unwritten() && self.leaving.is_empty() {
            return Ok(0);
        }
        let mut wrote = 0;
        if !self.segments.exists() {
            std::fs::create_dir_all(&self.segments)
                .and_then(|()| engram_log::sync_parent_dir(&self.segments))
                .map_err(|e| format!("{}: {e}", self.segments.display()))?;
        }
        if let Some(n) = self.torn_new {
            let path = self.segment_path(n);
            match std::fs::remove_file(&path) {
                Err(e) if e.kind() != std::io::ErrorKind::NotFound => return Err(format!("{}: {e}", path.display())),
                _ => engram_log::sync_parent_dir(&path).map_err(|e| format!("{}: {e}", path.display()))?,
            }
            self.torn_new = None;
        }
        // Segments others took the place of go first, held or not: a group
        // was written again only once no erasure was held, so what it held
        // is in another's place or erased durably. And nothing is appended
        // before they have gone, so an entry minted again under the handle
        // of one erased from them is never in two segments on disk.
        self.remove_leaving(t, cipher)?;
        let open = self.open.map(|(n, _, _)| n);
        let rewrites = if held {
            Vec::new()
        } else {
            t.rewrites(SEGMENT_BYTES as usize, SEGMENT_SMALL as usize, open)
        };
        for group in rewrites {
            let also: Vec<u32> = self.leaving.iter().copied().collect();
            match t.merged_frame(&group, &also) {
                Some(plain) => {
                    let n = self.next;
                    let path = self.packed_path(n);
                    let sealed = cipher.seal(&plain, &segment_binding(n, 0)).map_err(|e| e.to_string())?;
                    write_atomic(&path, &framed(&sealed)).map_err(|e| format!("{}: {e}", path.display()))?;
                    self.next = n.saturating_add(1);
                    t.merged(&group, Some(n));
                    wrote += plain.len();
                    // It names every segment leaving as one it takes the
                    // place of.
                    self.unnamed = false;
                }
                None => {
                    t.merged(&group, None);
                    self.unnamed = true;
                }
            }
            // What the group held is in another's place now, or erased:
            // its files go — before the erasure is told it is done — and
            // until they have, the record names them, as every segment
            // written whole after does.
            self.leaving.extend(&group);
            if open.is_some_and(|o| group.contains(&o)) {
                self.open = None;
            }
            self.dirty = true;
            self.remove_leaving(t, cipher)?;
            if self.torn.is_some_and(|n| group.contains(&n)) {
                self.torn = None;
            }
            #[cfg(test)]
            if self.fault == Some(SegmentFault::StopAfterRemoval) {
                self.fault = Some(SegmentFault::Stopped);
                return Err("the pass stopped once the group's files were removed (a fault the test set)".to_string());
            }
        }
        if held && self.torn.is_some() {
            return Ok(wrote);
        }
        loop {
            let (n, frames, len) = match self.open {
                Some((n, frames, len)) if len + SEGMENT_ROOM <= SEGMENT_BYTES => (n, frames, len),
                _ => (self.next, 0, 0),
            };
            let room = usize::try_from(SEGMENT_BYTES - len).expect("a segment is far below the address space");
            let frame = if held { t.unwritten_frame_held(room) } else { t.unwritten_frame(room) };
            let Some((plain, items)) = frame else {
                break;
            };
            let sealed = cipher.seal(&plain, &segment_binding(n, frames)).map_err(|e| e.to_string())?;
            let bytes = framed(&sealed);
            let path = self.segment_path(n);
            let first = frames == 0;
            if let Err(e) = self.append_frame(&path, &bytes, first) {
                // Left the newest: the next frame goes on in it, and a
                // segment begun past it would leave it torn where a start
                // refuses it. Its number, and where it ends, stay as they
                // were.
                return Err(match self.cut_back(&path, len, first) {
                    Ok(()) => format!("{}: {e}", path.display()),
                    Err(undo) => {
                        if first {
                            self.torn_new = Some(n);
                        } else {
                            t.restale(n);
                            self.torn = Some(n);
                        }
                        format!("{}: {e}; and undoing it: {undo}", path.display())
                    }
                });
            }
            if first {
                // Until the directory holds it, its number stays the next
                // segment's, and its first frame is written over again. Once
                // it does, the record is behind it: written at the end of the
                // pass, it names a next number past this one, which no later
                // start takes again, whatever goes of the files (L-1741).
                engram_log::sync_parent_dir(&path).map_err(|e| format!("{}: {e}", path.display()))?;
                self.dirty = true;
            }
            if held {
                t.appended_held(n, items);
            } else {
                t.appended(n, items);
            }
            wrote += plain.len();
            self.next = self.next.max(n.saturating_add(1));
            self.open = Some((n, frames + 1, len + bytes.len() as u64));
        }
        Ok(wrote)
    }

    /// Remove the files of the segments others took the place of
    /// ([`TableFiles::leaving`]), with any copy a write of one cut short left
    /// beside it, whose name nothing writes again once it has gone; and
    /// sync their directory. Those that went are let go of. Where no segment
    /// written whole names some of them as gone, the record, `t` the table
    /// the files hold, is written first, naming them so (L-1741): a crash
    /// between the files going and the record left a record that named them
    /// the table's, and a next number at one of theirs.
    fn remove_leaving(&mut self, t: &Subjects, cipher: &dyn AuditCipher) -> Result<(), String> {
        let Some(first) = self.leaving.first().copied() else {
            return Ok(());
        };
        if self.unnamed {
            self.commit(t, cipher)?;
        }
        for n in &self.leaving {
            for path in [self.segment_path(*n), self.packed_path(*n)] {
                for gone in [path.with_extension("tmp"), path] {
                    match std::fs::remove_file(&gone) {
                        Err(e) if e.kind() != std::io::ErrorKind::NotFound => {
                            return Err(format!("{}: {e}", gone.display()));
                        }
                        _ => {}
                    }
                }
            }
        }
        let path = self.segment_path(first);
        engram_log::sync_parent_dir(&path).map_err(|e| format!("{}: {e}", path.display()))?;
        self.leaving.clear();
        Ok(())
    }

    /// Append `bytes`, a frame, to the segment at `path`, and sync it: as a
    /// segment's first frame (`first`) over whatever its file holds — what
    /// an append to it that failed left — or after its frames.
    fn append_frame(&self, path: &Path, bytes: &[u8], first: bool) -> std::io::Result<()> {
        let mut f = std::fs::OpenOptions::new().write(true).create(first).truncate(first).append(!first).open(path)?;
        #[cfg(test)]
        if self.fault.is_some_and(|f| matches!(f, SegmentFault::Torn | SegmentFault::Stuck) || (f == SegmentFault::StuckNew && first)) {
            f.write_all(&bytes[..bytes.len() / 2])?;
            f.sync_all()?;
            return Err(std::io::Error::other("the disk is full (a fault the test set)"));
        }
        f.write_all(bytes)?;
        f.sync_all()
    }

    /// Undo an append to the segment at `path` that failed, durably: a new
    /// segment's file (`first`) removed, and one that held frames cut back
    /// to `len`, where it ended.
    fn cut_back(&mut self, path: &Path, len: u64, first: bool) -> std::io::Result<()> {
        #[cfg(test)]
        if matches!(self.fault.take(), Some(SegmentFault::Stuck | SegmentFault::StuckNew)) {
            return Err(std::io::Error::other("the disk refused that too (a fault the test set)"));
        }
        if first {
            return match std::fs::remove_file(path) {
                Err(e) if e.kind() != std::io::ErrorKind::NotFound => Err(e),
                _ => engram_log::sync_parent_dir(path),
            };
        }
        let f = std::fs::OpenOptions::new().write(true).open(path)?;
        f.set_len(len)?;
        f.sync_all()
    }

    /// Write the realms' parties' files that are due
    /// ([`Subjects::unwritten_party_files`]; L-1737): those an erasure
    /// changed, at once, under the next generation, which the record then
    /// names; and, with `routine`, the others, the realm that changed first
    /// first, or all: under a `bound` of files and bytes, none once the pass
    /// has written as many files, and none whose bytes would take what it
    /// has written past the bytes, but for the pass's first file. Each is
    /// written whole ([`write_atomic`]), and its file removed where its
    /// realm holds none. How many were written and how many bytes, and
    /// whether every realm's that changed is written now. Refused at the
    /// first write that fails, and what was not written is tried again at
    /// the next.
    fn write_parties(
        &mut self,
        t: &mut Subjects,
        cipher: &dyn AuditCipher,
        routine: bool,
        bound: Option<(usize, usize)>,
        waits: &mut dyn FnMut() -> bool,
    ) -> Result<(usize, usize, bool), String> {
        let due = t.unwritten_party_files();
        if due.is_empty() {
            return Ok((0, 0, true));
        }
        if !self.parties.exists() {
            std::fs::create_dir_all(&self.parties)
                .and_then(|()| engram_log::sync_parent_dir(&self.parties))
                .map_err(|e| format!("{}: {e}", self.parties.display()))?;
        }
        let (mut files, mut bytes) = (0usize, 0usize);
        for (realm, erased) in due {
            if !erased && (!routine || bound.is_some_and(|(most_files, _)| files >= most_files)) {
                break;
            }
            // A record waiting is served before the next file, once one is
            // written (ledger L-2552): a pass stops here as it does at its
            // bound, the rest left for the next, and an erased realm's file,
            // which the bound does not stop either, comes first.
            if !erased && files > 0 && waits() {
                break;
            }
            let generation = self.party_gens.get(&realm).copied().unwrap_or(0) + u32::from(erased);
            let path = self.party_path(realm);
            match t.encode_party_file(realm) {
                Some(plain) => {
                    // Looked at with this file's bytes in: before each file,
                    // a pass went past the bound by one, by up to some 110 KB
                    // for a tenant's realm and 1.6 MB for the server's.
                    let past = bound.is_some_and(|(_, most_bytes)| bytes + plain.len() > most_bytes);
                    if !erased && files > 0 && past {
                        break;
                    }
                    let sealed = cipher
                        .seal(&plain, &party_binding(realm, generation))
                        .map_err(|e| format!("{}: sealing it: {e}", path.display()))?;
                    write_atomic(&path, &[&generation.to_be_bytes()[..], &sealed[..]].concat())
                        .map_err(|e| format!("{}: {e}", path.display()))?;
                    bytes += plain.len();
                }
                None => match std::fs::remove_file(&path) {
                    Err(e) if e.kind() != std::io::ErrorKind::NotFound => {
                        return Err(format!("{}: {e}", path.display()));
                    }
                    _ => engram_log::sync_parent_dir(&path).map_err(|e| format!("{}: {e}", path.display()))?,
                },
            }
            files += 1;
            t.party_file_written(realm);
            if erased {
                self.party_gens.insert(realm, generation);
                self.dirty = true;
            }
        }
        Ok((files, bytes, t.unwritten_party_files().is_empty()))
    }

    /// Note on disk, before anything is erased, that this pass erases —
    /// its records from `from` on (the owner's decision of 2026-10-17). The
    /// files are written once the erasure's records are durable, and a
    /// crash between leaves a table that still links the subject to them:
    /// the next start finds the erasure by this note and finishes it
    /// ([`finish_erasures`]). A note already on disk, its erasures not yet
    /// in the files, is kept: it names the earlier records.
    ///
    /// `approved` are the approved erasures the pass makes, each with its
    /// request and its subject (L-1798): the note carries them, sealed under
    /// the audit key, so a start that finds it makes each in full and records
    /// it made for its request — the chain's records of an erasure name
    /// pseudonyms alone, so from them a start finishes only what reached the
    /// disk. A note already on disk takes this pass's beside its own.
    fn erasing(&mut self, from: u64, approved: &[NotedErasure], cipher: &dyn AuditCipher) -> Result<(), String> {
        let at = || self.erasing.display().to_string();
        let (from, noted) = if self.noted {
            if approved.is_empty() {
                return Ok(());
            }
            let sealed = std::fs::read(&self.erasing).map_err(|e| format!("{}: {e}", at()))?;
            let (held_from, mut noted) = open_note(cipher, &sealed)
                .ok_or_else(|| format!("{}: the note on disk does not open under the audit key", at()))?;
            noted.extend(approved.iter().cloned());
            (held_from, noted)
        } else {
            (from, approved.to_vec())
        };
        let sealed = cipher
            .seal(&encode_note(from, &noted), ERASURES_BINDING_V2)
            .map_err(|e| format!("{}: sealing it: {e}", at()))?;
        write_atomic(&self.erasing, &sealed).map_err(|e| format!("{}: {e}", at()))?;
        self.noted = true;
        Ok(())
    }

    /// Whether the files hold every erasure `log` has made: its subjects as
    /// they are now, the segments that held what it erased gone, its
    /// parties' files as of their last erasure, and the record naming them
    /// so.
    fn erasures_written(&self, log: &mut AuditLog) -> bool {
        let t = log.subjects_mut();
        !t.unwritten() && !t.party_erasures_unwritten() && self.leaving.is_empty() && !self.dirty
    }

    /// An erasure was made whose records, up to the chain length `to`, the
    /// pass's sync did not make durable (L-1736): the files take only what
    /// was minted (L-1821), and the note stays, until the chain's fsync
    /// reaches `to`.
    fn unsynced_erasure(&mut self, to: u64) {
        self.unsynced = Some(self.unsynced.map_or(to, |held| held.max(to)));
    }

    /// Write what has changed and is due: the subjects whenever they have;
    /// the parties an erasure changed at once, and the others when they
    /// were last written [`PARTIES_WRITTEN_EVERY_MS`] ago or never, the pass
    /// after while some are left past [`PARTY_FILES_A_PASS`] and
    /// [`PARTY_BYTES_A_PASS`], and all of them as the trail stops
    /// (`stopping`); and the record of the files where that changed. Encoded
    /// only then: a pass comes every second, and the parties at their bound
    /// are megabytes.
    fn save(&mut self, log: &mut AuditLog, cipher: &dyn AuditCipher, now_ms: u64, stopping: bool, health: &Health) {
        self.save_looking(log, cipher, now_ms, stopping, health, &mut || false);
    }

    /// [`TableFiles::save`], asking `waits` between the parties files, once
    /// one is written, whether a record waits: one that does is served before
    /// the next file, and the rest are written after it (ledger L-2552).
    fn save_looking(
        &mut self,
        log: &mut AuditLog,
        cipher: &dyn AuditCipher,
        now_ms: u64,
        stopping: bool,
        health: &Health,
        waits: &mut dyn FnMut() -> bool,
    ) {
        // An erasure whose records are not on the disk is not taken until
        // they are (L-1736): the table on disk without the subject, and the
        // chain without the records, would be an erasure the trail has no
        // record of, with no note left for the next start. The chain's fsync
        // alone decides it, so it is tried again here with no beacon: records
        // it made durable are on the disk whether a beacon attests them or
        // not, and a hold until the beacons publish kept every identity
        // minted while they were out from the table, and lost them at a
        // stop. Until then the table on disk still links the subject: no
        // segment that held what it erased is written again, and no realm's
        // parties are written, while what was minted beside it is appended
        // all the same (L-1821), its records as likely on the disk as the
        // erasure's. Held whole, it waited with the erasure, and a chain
        // whose file refuses every write, which makes nothing durable again
        // and so takes no record again, held it until the restart lost it:
        // the next start finishes the erasure from the note, from whatever
        // of its records reached the disk.
        if let Some(to) = self.unsynced {
            if log.durable_len() < to && !made_durable(log, health) {
                match self.write_minted(log.subjects_mut(), cipher) {
                    Ok(0) => {}
                    Ok(bytes) => table_written(health, bytes),
                    Err(why) => engram_observe::log_warn!(
                        "[engram-server] the audit subject table could not be written ({why}): what it holds that the \
                         disk does not is written at the next pass"
                    ),
                }
                return;
            }
            self.unsynced = None;
        }
        // A party's handle is under its realm's key, which the segments
        // hold: the parties are never written ahead of it.
        match self.write_subjects(log.subjects_mut(), cipher) {
            Ok(0) => {}
            Ok(bytes) => table_written(health, bytes),
            Err(why) => {
                engram_observe::log_warn!(
                    "[engram-server] the audit subject table could not be written ({why}): what it holds that the \
                     disk does not is written at the next pass"
                );
                return;
            }
        }
        // Nor does a party the table let go for room leave its realm's file
        // before the record that says so is on the disk (L-1820; remediation
        // plan M31), in a pass that erased nothing as in one that did: a sync
        // that failed before the chain's fsync — a record of what was let go
        // that could not be sealed, say — hands the count back, and a crash
        // after the file took the party out left the records that name it
        // naming a pseudonym that resolves to no one, with nothing on the
        // record of why, as an erased one's would. The fsync is tried again
        // here, the record of what was let go first; until it succeeds, the
        // parties wait.
        let let_go_recorded = log.let_go_durable() || made_durable(log, health);
        let routine =
            stopping || self.parties_at.is_none_or(|at| now_ms.saturating_sub(at) >= PARTIES_WRITTEN_EVERY_MS);
        let bound = (!stopping).then_some((PARTY_FILES_A_PASS, PARTY_BYTES_A_PASS));
        match let_go_recorded.then(|| self.write_parties(log.subjects_mut(), cipher, routine, bound, waits)) {
            None | Some(Ok((0, _, _))) => {}
            Some(Ok((_files, bytes, all))) => {
                #[cfg(test)]
                {
                    self.most_party_files = self.most_party_files.max(_files);
                }
                table_written(health, bytes);
                // Due again in a while once every change is on the disk;
                // until then, the next pass goes on with the rest.
                if routine && all {
                    self.parties_at = Some(now_ms);
                }
            }
            Some(Err(why)) => engram_observe::log_warn!(
                "[engram-server] the audit subject table's parties could not be written ({why}): what they hold \
                 that the disk does not is written at the next pass"
            ),
        }
        if let Err(why) = self.commit(log.subjects_mut(), cipher) {
            engram_observe::log_warn!(
                "[engram-server] the audit subject table's record of its files could not be written ({why}): it is \
                 written at the next pass"
            );
        }
        // The files hold every erasure noted: the note goes. One that stays
        // is only read again, by a start that finds nothing left to finish.
        if self.noted && self.erasures_written(log) {
            match std::fs::remove_file(&self.erasing) {
                Err(e) if e.kind() != std::io::ErrorKind::NotFound => {}
                _ => self.noted = false,
            }
        }
    }
}

/// Finish the erasures a stop or a crash cut short (the owner's decision of
/// 2026-10-17), as a trail starts: the note in its directory,
/// [`ERASURES_FILE`], names a pass that erased and whose subject table did
/// not reach the disk, so the erasure's records may be on the chain while
/// the table the start read still links the subject to them. Every
/// pseudonym those records name that the table still resolves is unlinked,
/// and that is recorded, durably ([`AuditLog::finish_erasures`]). Then each
/// approved erasure the note names (L-1798) whose record that it was made
/// for its request the chain does not hold is made in full — the subject
/// erased wherever the table still links it, its records appended — and
/// that record appended after them, durably: a crash anywhere among the
/// erasure's records, or before any reached the disk, left its request
/// pending, and approved again after the restart it erased what was left
/// and whatever the subject was recorded under since. One a legal hold the
/// trail keeps now holds back is left, its request pending, to be approved
/// once the hold is released. Then the table is written, and the note goes.
/// How many records were added.
///
/// A table that cannot be written refuses the start, by name, and keeps the
/// note for the next: served, the trail would say the subject was erased
/// while the table on disk links it to its records. So does a note that
/// does not open under the audit key, which this server did not write.
fn finish_erasures(
    log: &mut AuditLog,
    dir: &Path,
    files: &mut TableFiles,
    cipher: &dyn AuditCipher,
) -> Result<usize, String> {
    let note = dir.join(ERASURES_FILE);
    let sealed = match std::fs::read(&note) {
        Ok(b) => b,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(0),
        Err(e) => return Err(format!("{}: {e}", note.display())),
    };
    let (from, approved) = open_note(cipher, &sealed).ok_or_else(|| {
        format!(
            "the audit trail's note of erasures to finish, {}, does not open under the audit key: this server did not \
             write it",
            note.display()
        )
    })?;
    let now_ms = crate::unix_ms();
    let finished = log
        .finish_erasures(from, now_ms)
        .map_err(|e| format!("finishing the erasure a stop cut short, which {} names: {e}", note.display()))?;
    let (made, added) = made_in_full(log, &approved, now_ms)
        .map_err(|e| format!("making an approved erasure a stop cut short, which {} names, in full: {e}", note.display()))?;
    if !finished.is_empty() || made > 0 {
        let written = files
            .write_subjects(log.subjects_mut(), cipher)
            .and_then(|_| files.write_parties(log.subjects_mut(), cipher, false, None, &mut || false))
            .and_then(|_| files.commit(log.subjects_mut(), cipher));
        if written.is_err() || !files.erasures_written(log) {
            return Err(format!(
                "the audit subject table in {} could not be written to finish an erasure a stop cut short{}: the \
                 trail says the subject was erased, and the table on disk still links it to its records. The next \
                 start tries again",
                files.segments.display(),
                written.err().map(|why| format!(" ({why})")).unwrap_or_default()
            ));
        }
        if !finished.is_empty() {
            engram_observe::log_line!(
                "[engram-server] finished an erasure a stop cut short: {} pseudonym(s) the audit trail recorded erased \
                 were still in its subject table, and are not now",
                finished.len()
            );
        }
        if made > 0 {
            engram_observe::log_line!(
                "[engram-server] made {made} approved erasure(s) a stop cut short in full, each recorded made for its \
                 request: approved again after this start, a request is settled and erases nothing again"
            );
        }
    }
    match std::fs::remove_file(&note) {
        Err(e) if e.kind() != std::io::ErrorKind::NotFound => engram_observe::log_warn!(
            "[engram-server] the audit trail's note of erasures to finish, {}, could not be removed ({e}): the \
             trail tries again once it has written its subject table",
            note.display()
        ),
        _ => {}
    }
    Ok(finished.len() + added)
}

/// Make each of `approved`, the approved erasures a note of erasures to finish
/// names, in full where the chain holds no record that it was made for its
/// request (L-1798; [`finish_erasures`]): the subject erased wherever the
/// subject table still links it, then that record appended, and all of it
/// made durable before this returns, so the caller writes the table only once
/// the chain holds why. One a legal hold the trail keeps holds back now is
/// left as it is: its request is pending, and it is approved once the hold is
/// released. How many were made, and how many records that took.
fn made_in_full(log: &mut AuditLog, approved: &[NotedErasure], now_ms: u64) -> Result<(usize, usize), AuditError> {
    let (mut made, before) = (0usize, log.len());
    for n in approved {
        if log.privileged_recorded(engram_audit::ERASURE_MADE_FOR, &n.request, n.at_ms)? {
            continue;
        }
        if let Some(realm) = log.held_naming(&n.issuer, &n.subject, &BTreeSet::new()).first() {
            engram_observe::log_warn!(
                "[engram-server] an approved erasure a stop cut short, of request {}, was not made in full: a legal \
                 hold on realm {} keeps records that may name its subject. The request is pending, to be approved once \
                 the hold is released",
                n.request,
                realm.0
            );
            continue;
        }
        log.erase_subject_everywhere(&n.issuer, &n.subject, now_ms)?;
        let record = AuditEvent::privileged_on(engram_audit::ERASURE_MADE_FOR, engram_audit::SchemaName(n.request.clone()));
        log.append(now_ms, SYSTEM_REALM, None, None, record)?;
        made += 1;
    }
    if made > 0 {
        log.sync()?;
    }
    Ok((made, (log.len() - before) as usize))
}

/// Hand the events dropped since the thread last looked to the log, for
/// the next record it appends to report (remediation plan M34).
fn take_losses(losses: &std::sync::Mutex<Losses>, log: &mut AuditLog) {
    let mut l = lock(losses);
    if l.dropped > 0 {
        log.report_dropped(l.dropped, l.since);
        l.dropped = 0;
    }
}

/// The record that erasure `e` was made for the request an approval runs it
/// for ([`engram_audit::ERASURE_MADE_FOR`]; L-1706), filed under the system
/// realm: appended once the erasure's own records are, and made durable with
/// them by the pass's sync. The chain's file is written in the order its
/// records are appended, through a buffer that reaches the file whenever it
/// fills, and a start keeps its records up to the first that is not whole (as
/// a quarantine of a chain the start refuses as broken does): so what a crash
/// leaves of the pass is a prefix of it, and a prefix that holds this record
/// holds every record of the erasure, which the next start finishes from the
/// note ([`finish_erasures`]). Appended before them, a
/// crash could leave it without them, and an approval after the restart
/// would settle the request while the subject was still linked. A prefix
/// that holds some of the erasure's records and not this one — or none of
/// them — is made in full by the next start, from the note, which names the
/// approved erasure's request and subject, and this record appended then
/// (L-1798): the request is settled by it when approved again.
///
/// How many records that took — none for an erasure run at once — or, when
/// it could not be appended, an erasure made and not confirmed: an approval
/// after a restart would not know that it ran.
fn made_for(log: &mut AuditLog, e: &Erase, health: &Health) -> Result<u64, NotErased> {
    let Some(id) = &e.request else {
        return Ok(0);
    };
    let record = AuditEvent::privileged_on(engram_audit::ERASURE_MADE_FOR, engram_audit::SchemaName(id.clone()));
    fault_before_made_for(health)
        .and_then(|()| log.append(e.at_ms, SYSTEM_REALM, None, None, record).map(|_| 1).map_err(|why| why.to_string()))
        .map_err(|why| {
            NotErased::Failed(format!(
                "the erasure was made, and the record that it was made for request {id} could not be appended: {why}"
            ))
        })
}

/// The record that an erasure was made for its request refused before it is
/// appended, injected (tests only; nothing otherwise): what an append that
/// fails does to [`made_for`], the erasure itself made.
#[cfg(test)]
fn fault_before_made_for(health: &Health) -> Result<(), String> {
    if health.fail_made_for.swap(false, Ordering::SeqCst) {
        return Err("injected: the chain refused the record".into());
    }
    Ok(())
}

#[cfg(not(test))]
fn fault_before_made_for(_: &Health) -> Result<(), String> {
    Ok(())
}

/// A loss no record carried — events dropped at a share's bound with
/// nothing else to write, or by the last pass before a stop — reported on a
/// record of its own, so it is on the chain within a pass of the thread
/// rather than whenever the next record comes. How many records that took.
fn report_losses(log: &mut AuditLog, now_ms: u64) -> u64 {
    if log.dropped().is_none() {
        return 0;
    }
    match log.append(now_ms, SYSTEM_REALM, None, None, AuditEvent::privileged("audit events dropped")) {
        Ok(_) => 1,
        Err(e) => {
            engram_observe::log_warn!("[engram-server] a report of dropped audit events could not be recorded: {e}");
            0
        }
    }
}

/// Append the outage records `outages` are due — the server's own, filed
/// under the system realm; how many were appended.
fn append_outages(log: &mut AuditLog, now_ms: u64, outages: Vec<AuditEvent>) -> u64 {
    let mut appended = 0;
    for event in outages {
        match log.append(now_ms, SYSTEM_REALM, None, None, event) {
            Ok(_) => appended += 1,
            Err(e) => engram_observe::log_warn!("[engram-server] an audit export outage could not be recorded: {e}"),
        }
    }
    appended
}

/// Append the counts of the intervals `due` hands over, each its latest
/// repetition standing for every one counted; how many were appended.
fn append_counted(log: &mut AuditLog, due: Vec<(Latest, u64)>) -> u64 {
    let mut appended = 0;
    for (l, count) in due {
        let actor = l.actor.as_ref().map(|(r, i, s)| Actor {
            realm: *r,
            issuer: i,
            subject: s,
        });
        match log.append_counted(l.at_ms, l.realm, actor, l.connection, counted_event(l.event, count), count) {
            Ok(_) => appended += 1,
            Err(e) => engram_observe::log_warn!("[engram-server] a count of {count} repeated refusals could not be recorded: {e}"),
        }
    }
    appended
}

/// The clock's beacon, and what a failed one does to the trail.
///
/// A trail whose beacons cannot be published — the beacon file unwritable,
/// its filesystem full, or deleted from under a read-only directory — is not
/// attesting itself: a cut after its last beacon would go unseen for as long
/// as the failure lasts, and the interval the clock promises would lapse back to
/// `beacon_every` records, or to none. So a failed beacon makes the trail
/// refuse new records, as a failed fsync does, and the beacon is tried again
/// on every pass of the thread — not a minute later — until one publishes.
#[derive(Default)]
struct Attestation {
    failing: bool,
}

impl Attestation {
    /// The beacon the clock is due — or, while beacons fail, one at once —
    /// and whether the trail now attests itself.
    fn tick(&mut self, log: &mut AuditLog, now_ms: u64) -> bool {
        let beaconed = if self.failing {
            log.beacon_if_advanced()
        } else {
            log.tick(now_ms)
        };
        match beaconed {
            Ok(_) if self.failing => {
                engram_observe::log_line!("[engram-server] the audit beacons are published again; records are taken again");
                self.failing = false;
            }
            Ok(_) => {}
            Err(e) if !self.failing => {
                // A file that refused the beacon's fsync refuses every write
                // after it, so no beacon is published again: the database is
                // told that ([`tell_once`]), not that one will be.
                if log.sink_failed().is_none() {
                    engram_observe::log_error!(
                        "[engram-server] the audit beacon could not be published, and new records are \
                         refused until one is: {e}"
                    );
                }
                self.failing = true;
            }
            Err(_) => {}
        }
        !self.failing
    }
}

/// Whether the trail takes records after a pass: not while its last batch
/// failed to reach the disk or its beacons cannot be published; again once
/// it has drained onto disk, whatever was refused while its channel was full,
/// and attests itself.
fn settle(refusing: &AtomicBool, healthy: bool, drained: bool, attesting: bool) {
    if !healthy || !attesting {
        refusing.store(true, Ordering::Release);
    } else if drained {
        refusing.store(false, Ordering::Release);
    }
}

/// Tell the database that owns the trail, once, that the chain's file
/// refuses every write, if it now does. A file that refused one write
/// refuses every one after it (the write-ahead log's latch), so the trail
/// takes no record again: every statement whose record it must keep would be
/// refused, by a server that stays up. The database is told, and stops
/// (remediation, the review of #28). Called after each step of a pass that
/// writes to the file — a batch, the clock's beacon, the rotation —
/// since any of them can be the first to meet a failing disk.
fn tell_once(told: &mut bool, log: &AuditLog, health: &Health) {
    if *told {
        return;
    }
    let Some(why) = log.sink_failed() else {
        return;
    };
    *told = true;
    let hook = health.log_refused.lock().unwrap_or_else(|e| e.into_inner()).clone();
    match hook {
        Some(f) => f(why),
        None => engram_observe::log_error!(
            "[engram-server] the audit trail's log refuses every write ({why}): no record is \
             taken again until it is opened afresh"
        ),
    }
}

#[allow(clippy::too_many_arguments)]
fn run(
    mut log: AuditLog,
    rx: Receiver<Cmd>,
    cipher: Arc<dyn AuditCipher>,
    mut exporters: Vec<Exporter>,
    subjects_mode: SubjectExport,
    mut table: TableFiles,
    dir: PathBuf,
    health: Health,
) {
    // Whether the last batch reached disk: a trail whose fsync failed stays
    // refusing, however empty its channel.
    let mut healthy = true;
    // Whether the database was told the chain's file refuses every write.
    let mut told = false;
    let mut attestation = Attestation::default();
    // The first rotation is on the first pass: from the thread's start, a
    // server restarted more often than `rotation_interval_secs` never
    // rotated, and its chain grew without bound. The legal holds are the
    // log's already (`start_holding`).
    let mut last_rotation: Option<u64> = None;
    // What the operator's log was last told of the records kept for an
    // export past their retention (ledger L-2766).
    let mut told_unsent = None;
    // The beacons counted so far: a new chain's, published as it opened,
    // first.
    let mut beacons_seen = 0;
    count_beacons(&log, &mut beacons_seen);
    for e in exporters.iter_mut() {
        e.export(&log, cipher.as_ref(), subjects_mode);
    }
    // Who asked the trail to stop, once someone has. What was queued with
    // the stop is still taken: it was offered before the trail stopped.
    let mut stop: Option<Sender<bool>> = None;
    // A command the trail's own files found waiting and took off the
    // channel, for the next pass to begin with (ledger L-2552).
    let mut pending: Option<Cmd> = None;
    // The records written before an act whose outcome is not known yet, and
    // the corrections owed behind those whose act was refused.
    let mut unmade = crate::unmade::Unmade::default();
    // When the files were first put off for a waiting record since they last
    // had nothing left, in monotonic milliseconds.
    let mut put_off_since: Option<u64> = None;
    // The step of the files the next run begins at ([`FILE_STEPS`]).
    let mut next_file = 0_usize;
    // When the thread began, for a first rotation's ceiling: the first is
    // due at once.
    let started_ms = crate::unix_ms();
    // The thread's clock on its own steps, which the bell carries to the
    // release thread.
    let mut steps = Steps::new(Arc::clone(&health.answered));
    let mut slow_passes = crate::SlowPauses::default();
    let mut slow_file_runs = crate::SlowPauses::default();
    loop {
        // Legal holds placed or lifted, and subjects erased, recorded after
        // the batch's records: each statement's own record was durable
        // before it sent its hold or its erasure.
        let mut holds: Vec<Hold> = Vec::new();
        let mut erasures: Vec<Erase> = Vec::new();
        // Questions an erasure asks first, answered once this pass's records
        // are taken.
        let mut asks: Vec<Ask> = Vec::new();
        let first = match pending.take() {
            // Taken off the channel, and made a record of, as the files
            // looked for it ([`waiting_command`]).
            Some(cmd) => Some(cmd),
            None => {
                steps.enter(TrailStep::Waiting);
                match rx.recv_timeout(Duration::from_secs(1)).inspect(|_| health.shares.taken_off(1)) {
                    Ok(Cmd::Record(m)) => Some(Cmd::Record(taken_off(m, &health))),
                    // A key record's message is made here, on the trail's
                    // thread (`KeyRecord`), as it is taken off.
                    Ok(Cmd::Key(k)) => Some(Cmd::Record(taken_off(k.into_msg(), &health))),
                    Ok(cmd) => Some(cmd),
                    Err(RecvTimeoutError::Timeout) => None,
                    Err(RecvTimeoutError::Disconnected) => break,
                }
            }
        };
        steps.enter(TrailStep::Take);
        let pass_from_us = steps.since_us();
        let _held = health.paused.lock().unwrap_or_else(|e| e.into_inner());
        // The key records held aside, first: each was told before anything
        // its own thread sent after it (L-1136). Their messages are made
        // here, on the trail's thread, as the pass takes them; the whole
        // messages of the arm that makes them on the telling thread
        // (`KeyArm::Eager`), none on a server's trail, go before them.
        let (records, whole) = health.lazy_room.take_aside();
        let mut batch: Vec<Msg> = whole
            .into_iter()
            .chain(records.into_iter().map(KeyRecord::into_msg))
            .map(|m| taken_off(m, &health))
            .collect();
        let aside = batch.len();
        match first {
            Some(Cmd::Record(m)) => batch.push(m),
            // Made into a record as it was taken off, above; taken off here
            // were it not.
            Some(Cmd::Key(k)) => batch.push(taken_off(k.into_msg(), &health)),
            Some(Cmd::Stop(asker)) => stop = Some(asker),
            Some(Cmd::Hold(h)) => holds.push(h),
            Some(Cmd::Erase(e)) => erasures.push(e),
            Some(Cmd::Ask(a)) => asks.push(a),
            None => {}
        }
        // As much as the queue holds, and a record for each place held
        // (L-1179): a pass takes the whole channel.
        let most = health.queue + health.shares.placed();
        while batch.len() - aside < most {
            match rx.try_recv().inspect(|_| health.shares.taken_off(1)) {
                Ok(Cmd::Record(m)) => batch.push(taken_off(m, &health)),
                Ok(Cmd::Key(k)) => batch.push(taken_off(k.into_msg(), &health)),
                Ok(Cmd::Stop(asker)) => stop = Some(asker),
                Ok(Cmd::Hold(h)) => holds.push(h),
                Ok(Cmd::Erase(e)) => erasures.push(e),
                Ok(Cmd::Ask(a)) => asks.push(a),
                Err(_) => break,
            }
        }
        let drained = batch.len() - aside < most;
        // The counts of the intervals that have ended — every interval's, for
        // a trail stopping or erasing a subject — go on the record with this
        // batch.
        let counted = health.repeats.due(crate::unix_ms(), stop.is_some() || !erasures.is_empty());
        // Lazy events dropped while the channel held this batch, reported by
        // its first record; and the outages past their threshold, or ended
        // after it, recorded with it.
        take_losses(&health.losses, &mut log);
        let now_ms = crate::unix_ms();
        let outages: Vec<AuditEvent> = exporters
            .iter_mut()
            .enumerate()
            .filter_map(|(i, e)| e.outage(i as u32, now_ms))
            .collect();
        if let Some(why) = log.sink_failed() {
            // The chain's file refused a write, and refuses every one after
            // it (the write-ahead log's latch): nothing is appended again,
            // and every record queued is answered refused by this thread,
            // which lives on to refuse the next — it once panicked here, and
            // its handles were left offering records to a channel nothing
            // read (the review of #28). The database was told in the pass
            // the file failed, after whichever step met it — told here
            // otherwise, before a record is refused; only an open afresh,
            // strict or by quarantine, takes records again.
            tell_once(&mut told, &log, &health);
            steps.enter(TrailStep::Answer);
            let refused = format!("the audit trail's log refuses every write: {why}");
            for m in batch {
                if let Some(s) = m.share {
                    health.shares.release(s, 1);
                }
                if let Some(c) = &m.claim {
                    health.repeats.forget(c);
                }
                if let Some(d) = m.done {
                    answered_after(m.offered_us);
                    let _ = d.send(Err(refused.clone()));
                }
            }
            for h in holds {
                let _ = h.done.send(Err(refused.clone()));
            }
            // Not run, so nothing was erased, and the answer says so and why:
            // answered as one that failed, it was taken for an erasure not
            // confirmed, which may be done.
            let unrun = format!(
                "the audit trail's log refuses every write until it is opened afresh, so nothing was erased: {why}"
            );
            for e in erasures {
                let _ = e.done.send(Err(NotErased::Unwritable(unrun.clone())));
            }
            health.answered.ring();
            healthy = false;
        } else if !batch.is_empty()
            || !holds.is_empty()
            || !erasures.is_empty()
            || !counted.is_empty()
            || !outages.is_empty()
            || log.dropped().is_some()
            || unmade.due()
        {
            steps.enter(TrailStep::Seal);
            // First, so that each stands as near as it can behind the record
            // whose change was not made. Asked here too, as the line above is
            // not where something else is there to be written.
            let corrected = if unmade.due() { unmade.correct(&mut log, now_ms) } else { 0 };
            let answering = batch.len();
            let mut replies = Vec::with_capacity(batch.len());
            let mut ages = Vec::with_capacity(batch.len());
            let mut held: BTreeMap<AuditShare, usize> = BTreeMap::new();
            for m in batch {
                let actor = m.actor.as_ref().map(|(r, i, s)| Actor {
                    realm: *r,
                    issuer: i,
                    subject: s,
                });
                if let Some(s) = m.share {
                    *held.entry(s).or_default() += 1;
                }
                // Its correction could not be kept for it: refused unwritten.
                if m.act.is_some() && unmade.full() {
                    ages.push(m.offered_us);
                    let why = "too many changes that were not made wait for the trail to say so".to_string();
                    replies.push((m.done, m.claim, Err(AuditError::Io(why))));
                    continue;
                }
                let r = log.append(m.at_ms, m.realm, actor, m.connection, m.event);
                if let (Ok(seq), Some(act)) = (&r, m.act) {
                    unmade.watch(*seq, m.realm, act);
                }
                ages.push(m.offered_us);
                replies.push((m.done, m.claim, r));
            }
            // Recorded and applied together: the hold's record and the
            // realm held, or let go, before this thread's next rotation.
            let placed: Vec<(Answer, Result<u64, AuditError>)> = holds
                .into_iter()
                .map(|h| {
                    // A hold it does not confirm is kept to all the same, as
                    // its record says. A release it does not confirm is not.
                    let at = log.len();
                    let r = log.legal_hold(h.realm, h.on, h.at_ms);
                    if !h.on && r.is_err() && log.len() > at {
                        unmade.not_made(at, SYSTEM_REALM);
                    }
                    (h.done, r)
                })
                .collect();
            // Counted before an erasure, written before it: a count names its
            // latest repetition's actor and claim in the clear until it is
            // written, and written after the erasure, it would name the
            // subject under a fresh pseudonym, for acts made before it.
            let counts = append_counted(&mut log, counted);
            // Erased after the batch, so a record of the subject's in it has
            // the pseudonym the erasure unlinks, and not a fresh one. Not
            // while a legal hold keeps records that name the subject: asked
            // here, on the thread that erases, of the table as it stands now.
            // Noted on disk first, where the erasure's records begin, for a
            // crash before the table is written (the owner's decision of
            // 2026-10-17): unnoted, nothing is erased. With it, each approved
            // erasure no hold keeps back, by its request and subject, which a
            // start makes in full from the note (L-1798).
            let holding: Vec<Option<Realm>> = erasures
                .iter()
                .map(|e| log.held_naming(&e.issuer, &e.subject, &e.held).first().copied())
                .collect();
            let approved: Vec<NotedErasure> = erasures
                .iter()
                .zip(&holding)
                .filter_map(|(e, held)| match (&e.request, held) {
                    (Some(request), None) => Some(NotedErasure {
                        request: request.clone(),
                        issuer: e.issuer.clone(),
                        subject: e.subject.clone(),
                        at_ms: e.at_ms,
                    }),
                    _ => None,
                })
                .collect();
            let noted = if erasures.is_empty() {
                Ok(())
            } else {
                table.erasing(log.len(), &approved, cipher.as_ref())
            };
            // Said in the log too, once a pass: the administrator is told, and
            // the operator is the one who frees the disk.
            if let Err(why) = &noted {
                engram_observe::log_warn!(
                    "[engram-server] the audit trail erased nothing: the note that finishes an erasure a crash cuts \
                     short could not be written ({why})"
                );
            }
            // Each with the records it added beside its pseudonyms' — the
            // one that it was made for an approval's request, appended after
            // them ([`made_for`]) — and whether it unlinked any.
            let erased: Vec<(ErasureAnswer, Result<u64, NotErased>, u64, bool)> = erasures
                .into_iter()
                .zip(holding)
                .map(|(e, held)| {
                    let (mut marked, mut unlinked_any) = (0, false);
                    let r = match (held, &noted) {
                        (Some(realm), _) => Err(NotErased::Held(realm)),
                        (None, Err(why)) => Err(NotErased::Unnoted(format!(
                            "the note that finishes the erasure after a crash could not be written, so nothing was \
                             erased: {why}"
                        ))),
                        (None, Ok(())) => {
                            let from = log.len();
                            let r = log.erase_subject_everywhere(&e.issuer, &e.subject, e.at_ms);
                            // A pseudonym is unlinked only once its record is
                            // appended, so any appended is one unlinked, though
                            // the erasure failed part way.
                            unlinked_any = log.len() > from;
                            match r {
                                // Erased: a record that it was made for the
                                // request that is not appended leaves it
                                // unconfirmed, not undone.
                                Ok(unlinked) => made_for(&mut log, &e, &health).map(|m| {
                                    marked = m;
                                    unlinked.len() as u64
                                }),
                                Err(why) => Err(NotErased::Failed(why.to_string())),
                            }
                        }
                    };
                    (e.done, r, marked, unlinked_any)
                })
                .collect();
            // Where the erasures' records end: the chain's fsync must reach
            // here before the subject table on disk takes them (L-1736).
            let erased_to = log.len();
            let counts = corrected + counts + append_outages(&mut log, now_ms, outages) + report_losses(&mut log, now_ms);
            steps.enter(TrailStep::Sync);
            fault_before_sync(&health, &mut log);
            slow_disk(&health, log.len());
            // The sync records what the subject table let go first.
            let before = log.len();
            let synced = cut_short(&health).and_then(|()| log.sync());
            // Timed with a beacon it published (ledger L-2552): every record
            // the pass answers waits on both.
            let sync_us = steps.enter(TrailStep::Answer);
            counted_sync(sync_us);
            // A beacon the sync published, its fsync paid before any reply
            // below goes out, is counted before one does.
            count_beacons(&log, &mut beacons_seen);
            healthy = synced.is_ok();
            if healthy {
                // A failed sync made nothing durable and cost no fsync.
                count_synced_batch(&health, counts + (log.len() - before));
                lock(&health.losses).durable = log.len().saturating_sub(1);
            }
            // Told before any caller hears its record was refused.
            tell_once(&mut told, &log, &health);
            // Out of the channel, so out of their shares, whether they
            // reached the disk or not: a trail that failed to write refuses
            // everyone until it writes again.
            for (s, n) in held {
                health.shares.release(s, n);
            }
            for ((done, claim, r), offered_us) in replies.into_iter().zip(ages) {
                let r = match (&synced, r) {
                    (Ok(()), Ok(seq)) => {
                        counters::RECORDS.fetch_add(1, Ordering::Relaxed);
                        Ok(seq)
                    }
                    (Err(e), _) => Err(e.to_string()),
                    (_, Err(e)) => Err(e.to_string()),
                };
                // A first that is not on the disk gives its tally up before
                // its caller hears so: the next repetition is a first again,
                // not counted behind a record that never was.
                if let (Err(_), Some(c)) = (&r, &claim) {
                    health.repeats.forget(c);
                }
                if let Some(d) = done {
                    answered_after(offered_us);
                    let _ = d.send(r);
                }
            }
            for (done, r) in placed {
                let r = match (&synced, r) {
                    (Ok(()), Ok(seq)) => {
                        counters::RECORDS.fetch_add(1, Ordering::Relaxed);
                        Ok(seq)
                    }
                    (Err(e), _) => Err(e.to_string()),
                    (_, Err(e)) => Err(e.to_string()),
                };
                let _ = done.send(r);
            }
            // The release thread looks again at every ticket it holds: rung
            // as the tickets are answered, before an erasure below writes the
            // subject table, which no ticket waits on.
            health.answered.ring();
            // NAMES DO NOT WAIT (ledger L-2552; a security ruling): the
            // identities this pass minted are appended to the subject table
            // now, whatever records wait — one frame of the newest segment,
            // one fsync, and the index too when a segment begins. A crash
            // that took a new identity's name would leave its records
            // verifiable and naming nobody, for good, and no export brings it
            // back. Appended as an erasure held from the files appends what
            // is minted beside it, no segment written again, so nothing here
            // waits on an erasure's own order (L-1736, L-1821).
            steps.enter(TrailStep::Names);
            match table.write_minted(log.subjects_mut(), cipher.as_ref()) {
                Ok(0) => {}
                Ok(bytes) => table_written(&health, bytes),
                Err(why) => engram_observe::log_warn!(
                    "[engram-server] the audit subject table could not take the identities a pass minted ({why}): \
                     they are written at the next pass"
                ),
            }
            let pass_us = steps.since_us().saturating_sub(pass_from_us);
            if pass_us >= crate::SLOW_PAUSE_MICROS {
                slow_passes.note(
                    &format!(
                        "an audit trail pass answering {answering} record(s), {} ms of it the sync,",
                        sync_us / 1000
                    ),
                    pass_us,
                );
            }
            if !erased.is_empty() {
                steps.enter(TrailStep::Table);
                // An erasure is answered once the table on disk holds it: a
                // restart from the table as it was would link the subject to
                // its records again. A table that could not be written is
                // tried again on every pass, as any change to it is. One that
                // unlinked a pseudonym, and whose records the chain's fsync
                // did not reach, is kept from the table until it does
                // (L-1736); one whose records it reached is on the disk, a
                // beacon attesting it or not, and the table takes it now.
                if erased.iter().any(|(_, _, _, unlinked_any)| *unlinked_any) && log.durable_len() < erased_to {
                    table.unsynced_erasure(erased_to);
                }
                table.save(&mut log, cipher.as_ref(), crate::unix_ms(), false, &health);
                let written = table.erasures_written(&mut log);
                let durable = log.durable_len() >= erased_to;
                for (done, r, marked, _) in erased {
                    let r = match (&synced, r) {
                        // Nothing was erased, and nothing waited on the disk.
                        (_, Err(NotErased::Held(realm))) => Err(NotErased::Held(realm)),
                        (_, Err(NotErased::Unnoted(why))) => Err(NotErased::Unnoted(why)),
                        (Ok(()), Ok(n)) if written => {
                            counters::RECORDS.fetch_add(n + marked, Ordering::Relaxed);
                            Ok(n)
                        }
                        // On the disk, and the table on disk holds it, but
                        // unattested: not confirmed, as no record of the
                        // pass is, and said why.
                        (Err(e), Ok(_)) if durable && written => Err(NotErased::Unattested(format!(
                            "its records are on the disk and the subject table on disk no longer links the subject, \
                             but the sync that was to attest the records failed ({e})"
                        ))),
                        // Made in memory, and its records not durable: not
                        // confirmed, and said why — the table on disk and the
                        // next start settle it as above.
                        (Err(e), _) if !durable => Err(NotErased::Unsynced(format!(
                            "the sync that was to make its records durable failed ({e})"
                        ))),
                        (_, Ok(_)) => Err(NotErased::Failed("the audit subject table could not be written".to_string())),
                        (_, Err(e)) => Err(e),
                    };
                    let _ = done.send(r);
                }
            }
        }
        // Answered after this pass's records are taken, so a record of the
        // subject's among them is counted: from the table in memory, which
        // holds what the trail took whether its file took it or not.
        for a in asks {
            match a {
                Ask::HoldsNaming {
                    issuer,
                    subject,
                    held,
                    done,
                } => {
                    let _ = done.send(log.held_naming(&issuer, &subject, &held));
                }
                Ask::ErasureMade { request, since_ms, done } => {
                    let made = log
                        .privileged_recorded(engram_audit::ERASURE_MADE_FOR, &request, since_ms)
                        .map_err(|e| e.to_string());
                    let _ = done.send(made);
                }
            }
        }
        // The clock's beacon: a quiet trail that advanced is attested within
        // `beacon_interval_secs`, whatever `beacon_every` is.
        steps.enter(TrailStep::Beacon);
        fault_before_beacon(&health, &mut log);
        let attesting = attestation.tick(&mut log, crate::unix_ms());
        count_beacons(&log, &mut beacons_seen);
        // On a quiet trail the beacon's fsync is as often the first to meet
        // a failing disk as a batch's.
        tell_once(&mut told, &log, &health);
        settle(&health.refusing, healthy, drained, attesting);
        drop(_held);
        // THE TRAIL'S OWN FILES, AFTER THE RECORDS (ledger L-2552). The export
        // targets and their cursors, the subject table — what an erasure
        // writes again, and the parties files; the identities a pass mints
        // are appended after its answers and never wait — and the rotation
        // are written after the pass, in that order, each run resuming at the
        // step the last stopped before. Before each step the thread looks for
        // a command waiting on the channel, and between the parties files
        // once one is written: one waiting is taken off it, for the next pass
        // to begin with, and the files stop for that pass. So a record offered
        // while they are written waits for the step in hand, or the parties
        // file in hand, and not for what comes after it. Put off for
        // [`FILES_PUT_OFF_AT_MOST_MS`] since they last had nothing left, they
        // go on one step a pass with a record waiting: the step, then the
        // record. A rotation is not made while a record waits, a retention
        // being a minimum, until it is [`ROTATION_LATE_AT_MOST_INTERVALS`]
        // late: then it is, so a client that keeps records coming cannot
        // hold the chain past its retention without bound. A stop writes
        // them all, whatever waits.
        //
        // Nothing they write is a record's durability: each record was on
        // the disk before it was answered. What they hold that the disk does
        // not yet hold is what a crash between the answer and the files
        // loses: the names of the sources and claims minted since the parties
        // files were last written (their records name pseudonyms the table on
        // disk does not resolve), an export cursor behind records the next
        // start exports again, and a rotation the next start's first pass
        // makes.
        let stopping = stop.is_some();
        if stopping {
            next_file = 0;
        }
        let files_from_us = crate::mono_micros();
        let mut files_us = [0_u64; FILE_STEPS.len()];
        // Whether a record waiting was served before the files went on, and
        // whether they came to their end.
        let (mut put_off, mut ended) = (false, false);
        // Whether a rotation was made past its ceiling with a record waiting.
        let mut rotation_forced = false;
        loop {
            let step = FILE_STEPS[next_file];
            // Past the bound, this one step is written with the record
            // waiting, and the record served after it.
            let mut overdue = false;
            // A rotation late past its ceiling is made with the record
            // waiting, and the record served after it.
            let mut forced = false;
            if !stopping && pending.is_none() {
                if let Some(cmd) = waiting_command(&rx, &health) {
                    pending = Some(cmd);
                    let since = *put_off_since.get_or_insert_with(crate::mono_ms);
                    overdue = crate::mono_ms().saturating_sub(since) >= FILES_PUT_OFF_AT_MOST_MS;
                    forced = step == TrailStep::Rotation
                        && rotation_late(last_rotation, started_ms, crate::unix_ms(), health.rotate_every_ms);
                    if !forced && (!overdue || step == TrailStep::Rotation) {
                        counters::FILES_PUT_OFF.fetch_add(1, Ordering::Relaxed);
                        put_off = true;
                        // A rotation waits for a moment no record does, up
                        // to its ceiling: the run after begins again at the
                        // export.
                        if step == TrailStep::Rotation {
                            next_file = 0;
                            ended = true;
                        }
                        break;
                    }
                    if forced {
                        counters::ROTATIONS_FORCED.fetch_add(1, Ordering::Relaxed);
                        rotation_forced = true;
                    } else {
                        counters::FILES_OVERDUE.fetch_add(1, Ordering::Relaxed);
                    }
                }
            }
            steps.enter(step);
            let step_from_us = steps.since_us();
            slow_files(&health, step);
            match step {
                // Exported only while the chain's file takes writes, and
                // only what an fsync made durable (L-1823): past a refused
                // write or fsync, or a sync that failed before it, what the
                // chain holds in memory may not be on disk. The cursors are
                // durable, so the next open exports what is.
                TrailStep::Export => {
                    if log.sink_failed().is_none() {
                        for e in exporters.iter_mut() {
                            e.export(&log, cipher.as_ref(), subjects_mode);
                        }
                    }
                }
                TrailStep::Table => {
                    // Between the parties files, once one is written: a
                    // record waiting is taken for the next pass, and the
                    // files after it wait for that pass.
                    let mut waits = || {
                        if pending.is_none() && !stopping {
                            pending = waiting_command(&rx, &health);
                        }
                        pending.is_some()
                    };
                    table.save_looking(&mut log, cipher.as_ref(), crate::unix_ms(), stopping, &health, &mut waits);
                }
                // A stop rotates nothing: the next start's first pass does.
                _ if stopping => {}
                _ => {
                    let now = crate::unix_ms();
                    if forced {
                        engram_observe::log_warn!(
                            "[engram-server] {} audit rotation made with a record waiting: it was put off past \
                             {ROTATION_LATE_AT_MOST_INTERVALS} rotation interval(s) late, and a chain past its \
                             retention may grow no longer than that (ledger L-2552)",
                            crate::unix_ms_tag()
                        );
                    }
                    if last_rotation.is_none_or(|at| now.saturating_sub(at) >= health.rotate_every_ms) {
                        last_rotation = Some(now);
                        let free = || crate::volume_free_space(&dir).ok();
                        if let Err(e) =
                            rotate_trail(&mut log, &exporters, now, health.unsent_max_mb, &free, &mut told_unsent)
                        {
                            engram_observe::log_warn!("[engram-server] audit rotation failed: {e}");
                            // Its record, its beacon or its directory's sync
                            // may have met a failing disk.
                            tell_once(&mut told, &log, &health);
                        }
                        count_beacons(&log, &mut beacons_seen);
                    }
                }
            }
            files_us[next_file] = crate::mono_micros().saturating_sub(step_from_us);
            next_file += 1;
            if next_file == FILE_STEPS.len() {
                next_file = 0;
                ended = true;
                break;
            }
            // The one step written past the bound, or a record taken between
            // the parties files: the record goes first.
            if pending.is_some() {
                if !overdue {
                    counters::FILES_PUT_OFF.fetch_add(1, Ordering::Relaxed);
                    put_off_since.get_or_insert_with(crate::mono_ms);
                }
                put_off = true;
                break;
            }
        }
        // The clock of putting off stops only once nothing is left: the files
        // came to their end and the subject table holds nothing the disk does
        // not. A run that stopped at a bound — the parties' own, or a record
        // waiting — leaves it going, so a backlog of parties files goes on
        // one step a pass, never put off for the bound again until it is
        // written.
        if ended && !log.subjects_mut().unwritten() && log.subjects_mut().unwritten_party_files().is_empty() {
            put_off_since = None;
        }
        let files_took = crate::mono_micros().saturating_sub(files_from_us);
        if files_took >= crate::SLOW_PAUSE_MICROS {
            slow_file_runs.note(
                &format!(
                    "the audit trail's own files (export {} ms, subject table {} ms, rotation {} ms{}{}),",
                    files_us[0] / 1000,
                    files_us[1] / 1000,
                    files_us[2] / 1000,
                    if rotation_forced { ", the rotation forced past its ceiling with a record waiting" } else { "" },
                    if put_off { ", stopped for a waiting record" } else { "" }
                ),
                files_took,
            );
        }
        if stopping {
            break;
        }
    }
    // Stopped — asked to, or with every handle gone: what was still being
    // counted is written, and the last records get their beacon, so a cut
    // made after them is caught at the next boot. A record left in the
    // channel is dropped with it, and its sender refused rather than told it
    // is durable.
    left_behind(rx, &health);
    let counted = health.repeats.due(crate::unix_ms(), true);
    take_losses(&health.losses, &mut log);
    let unmade_due = unmade.due();
    let wrote = log.sink_failed().is_none() && (!counted.is_empty() || log.dropped().is_some() || unmade_due);
    if wrote {
        let corrected = unmade.correct(&mut log, crate::unix_ms());
        let counts = corrected + append_counted(&mut log, counted) + report_losses(&mut log, crate::unix_ms());
        let before = log.len();
        if log.sync().is_ok() {
            count_synced_batch(&health, counts + (log.len() - before));
        }
    }
    // A count names its latest repetition's source and claim, which may have
    // been minted only now, so the table is written after it — and whatever
    // of the parties was put off, the trail being done — and what no run of
    // the files exported is: what was written now, and a last pass's records,
    // whose run of the files began past the export, at the step the run
    // before it had stopped at for them (ledger L-2552).
    table.save(&mut log, cipher.as_ref(), crate::unix_ms(), true, &health);
    if log.sink_failed().is_none() {
        for e in exporters.iter_mut() {
            e.export(&log, cipher.as_ref(), subjects_mode);
        }
    }
    let beaconed = match log.beacon_if_advanced() {
        Ok(_) => true,
        Err(e) => {
            engram_observe::log_error!("[engram-server] the stop's audit beacon could not be published: {e}");
            false
        }
    };
    // The stop's sync's beacon, if it published one, and the stop's own.
    count_beacons(&log, &mut beacons_seen);
    if let Some(asker) = stop {
        let _ = asker.send(beaconed);
    }
}

/// `m`, taken off the channel: a lazy event — a record nobody waits for —
/// gives its place in the lazy events' part of it back ([`LazyRoom`]). Every
/// such record holds one, offered while the trail shared its channel out or
/// not ([`LazyRoom::hold`]), so what is given back is a place it took.
fn taken_off(m: Msg, health: &Health) -> Msg {
    if m.done.is_none() {
        health.lazy_room.release(1);
    }
    m
}

/// A command waiting on the trail's channel, taken off it as a pass takes
/// one — a record made of a key record, its place given back — for the next
/// pass to begin with; `None` when nothing waits (ledger L-2552).
fn waiting_command(rx: &Receiver<Cmd>, health: &Health) -> Option<Cmd> {
    let cmd = rx.try_recv().ok()?;
    health.shares.taken_off(1);
    Some(match cmd {
        Cmd::Record(m) => Cmd::Record(taken_off(m, health)),
        Cmd::Key(k) => Cmd::Record(taken_off(k.into_msg(), health)),
        other => other,
    })
}

/// A record offered at `offered_us` is answered now: its wait, from its
/// offer to its answer, counted against the longest
/// ([`counters::ANSWERED_AGE_MAX_MICROS`]).
fn answered_after(offered_us: u64) {
    let waited = crate::mono_micros().saturating_sub(offered_us);
    counters::ANSWERED_AGE_MAX_MICROS.fetch_max(waited, Ordering::Relaxed);
}

/// A pass's sync took `micros`: the chain's fsync, and a beacon's when one
/// was due (ledger L-2552).
fn counted_sync(micros: u64) {
    counters::SYNC_MICROS.fetch_add(micros, Ordering::Relaxed);
    counters::SYNC_MAX_MICROS.fetch_max(micros, Ordering::Relaxed);
    if micros >= crate::SLOW_PAUSE_MICROS {
        counters::SLOW_SYNCS.fetch_add(1, Ordering::Relaxed);
    }
}

/// The audit thread's clock on its own steps: the step it is in, told to
/// the bell for the release thread to name ([`Answered::step`]), and the
/// longest each step took ([`counters::STEP_MAX_MICROS`]).
struct Steps {
    bell: Arc<Answered>,
    at: TrailStep,
    since_us: u64,
}

impl Steps {
    fn new(bell: Arc<Answered>) -> Steps {
        let since_us = crate::mono_micros();
        bell.enter(TrailStep::Waiting, since_us);
        Steps {
            bell,
            at: TrailStep::Waiting,
            since_us,
        }
    }

    /// Enter `step`: how long the step it leaves took, in microseconds.
    fn enter(&mut self, step: TrailStep) -> u64 {
        let now_us = crate::mono_micros();
        let took = now_us.saturating_sub(self.since_us);
        if let Some(i) = self.at.timed() {
            counters::STEP_MAX_MICROS[i].fetch_max(took, Ordering::Relaxed);
            self.bell.took(self.at, took);
        }
        self.at = step;
        self.since_us = now_us;
        self.bell.enter(step, now_us);
        took
    }

    /// When the step it is in began, in monotonic microseconds.
    fn since_us(&self) -> u64 {
        self.since_us
    }
}

/// The beacons' store, each publish timed (ledger L-2552): a beacon is
/// written and fsynced on its own filesystem, and the records of a pass
/// whose sync publishes one wait on it.
struct TimedBeacons<B>(B);

impl<B: engram_audit::BeaconStore> engram_audit::BeaconStore for TimedBeacons<B> {
    fn publish(&mut self, b: engram_audit::Beacon) -> Result<(), AuditError> {
        let from_us = crate::mono_micros();
        let published = self.0.publish(b);
        let took = crate::mono_micros().saturating_sub(from_us);
        counters::BEACON_MAX_MICROS.fetch_max(took, Ordering::Relaxed);
        if took >= crate::SLOW_PAUSE_MICROS {
            counters::SLOW_BEACONS.fetch_add(1, Ordering::Relaxed);
        }
        published
    }

    fn latest(&self) -> Result<Option<engram_audit::Beacon>, AuditError> {
        self.0.latest()
    }

    fn each(&self, each: &mut dyn FnMut(&engram_audit::Beacon)) -> Result<(), AuditError> {
        self.0.each(each)
    }

    fn set_aside(&mut self, suffix: &str) -> Result<Option<String>, AuditError> {
        self.0.set_aside(suffix)
    }
}

/// [`taken_off`] for a key record never written: nobody waits for one, so
/// it gives its place in the lazy events' part back, and no message is made
/// of it to be dropped.
fn key_taken_off(_k: KeyRecord, health: &Health) {
    health.lazy_room.release(1);
}

/// What a stopping trail's channel holds once its last batch is taken,
/// dropped with the channel (remediation plan M34), and the key records held
/// aside since ([`LazyRoom::hold_aside`]): a lazy event — a session closing
/// as the server stops, a key unwrapped — is counted, and so under
/// `fail_open` is a record whose caller then goes on without it, as losses
/// for the trail's last record to report. A record whose sender waits is
/// refused, never told it is durable.
///
/// The channel goes with it, so a record offered after this is refused as
/// one offered to a stopped trail, rather than left where nothing reads it;
/// a key record held aside after it is refused so too.
fn left_behind(rx: Receiver<Cmd>, health: &Health) {
    let mut lost = 0;
    // And the key records held aside since its last pass took them, each a
    // lazy event: nothing is held aside once this has closed it. The whole
    // messages of the arm that makes them on the telling thread
    // (`KeyArm::Eager`) are lazy events too.
    let (records, whole) = health.lazy_room.close_aside();
    for k in records {
        key_taken_off(k, health);
        counters::LAZY_DROPPED.fetch_add(1, Ordering::Relaxed);
        lost += 1;
    }
    for m in whole {
        drop(taken_off(m, health));
        counters::LAZY_DROPPED.fetch_add(1, Ordering::Relaxed);
        lost += 1;
    }
    while let Ok(cmd) = rx.try_recv().inspect(|_| health.shares.taken_off(1)) {
        if let Cmd::Key(k) = cmd {
            key_taken_off(k, health);
            counters::LAZY_DROPPED.fetch_add(1, Ordering::Relaxed);
            lost += 1;
        } else if let Cmd::Record(m) = cmd {
            let m = taken_off(m, health);
            // Never written, so none is counted behind it: what was counted
            // already goes on the trail's last record.
            if let Some(c) = &m.claim {
                health.repeats.forget(c);
            }
            if m.done.is_none() {
                counters::LAZY_DROPPED.fetch_add(1, Ordering::Relaxed);
                lost += 1;
            } else if health.fail_open {
                lost += 1;
            }
        }
    }
    drop(rx);
    // Their tickets are answered, refused, by the channel's end.
    health.answered.ring();
    if lost > 0 {
        let mut l = lock(&health.losses);
        if l.dropped == 0 {
            l.since = l.durable;
        }
        l.dropped += lost;
    }
}

/// Stop every audit trail this process started, for a process about to exit:
/// each makes what is queued durable, publishes a beacon for it and stops,
/// however many handles on it are still alive — the key rotation thread and
/// every connection hold one for the life of the process, so waiting for the
/// last to drop would be waiting forever. A record offered to a stopped trail
/// is refused.
///
/// A trail whose own stop is already under way — the database's, which its
/// close took out of the list as it asked it to stop — is waited for too: a
/// process that exits the moment this returns, as on a console close, would
/// otherwise cut that stop off before its last beacon.
///
/// Waits `within` in all. `Ok` with the number of trails stopped, or waited
/// for, when every one confirmed its beacon; `Err`, saying how many did not,
/// otherwise — a stop still under way at the bound among them.
pub fn close_every_trail(within: Duration) -> Result<usize, String> {
    let deadline = std::time::Instant::now() + within;
    // Out of the list and counted under way in one step, as a trail's own
    // stop takes it: a close that runs beside this one waits for these.
    let (trails, elsewhere, failed_before) = {
        let mut listed = TRAILS.lock().unwrap_or_else(|e| e.into_inner());
        let trails: Vec<Arc<Channel>> = listed.drain(..).filter_map(|t| t.upgrade()).collect();
        let mut stops = lock(&STOPS);
        let elsewhere = stops.under_way;
        stops.under_way += trails.len();
        (trails, elsewhere, stops.unconfirmed)
    };
    let mut asked = Vec::with_capacity(trails.len());
    for tx in &trails {
        let (answer, answered) = channel();
        let mut cmd = Cmd::Stop(answer);
        loop {
            match tx.try_send(cmd) {
                Ok(()) => {
                    asked.push(answered);
                    break;
                }
                Err(TrySendError::Full(back)) if std::time::Instant::now() < deadline => {
                    cmd = back;
                    std::thread::sleep(Duration::from_millis(1));
                }
                // Stopped already, or out of time: it confirms nothing.
                Err(_) => {
                    stop_ended(false);
                    break;
                }
            }
        }
    }
    let beaconed = asked
        .into_iter()
        .filter(|a| {
            let left = deadline.saturating_duration_since(std::time::Instant::now());
            let confirmed = matches!(a.recv_timeout(left), Ok(true));
            stop_ended(confirmed);
            confirmed
        })
        .count();
    // Then the stops under way that this did not ask.
    let mut stops = lock(&STOPS);
    while stops.under_way > 0 {
        let left = deadline.saturating_duration_since(std::time::Instant::now());
        if left.is_zero() {
            break;
        }
        stops = STOPPED.wait_timeout(stops, left).unwrap_or_else(|e| e.into_inner()).0;
    }
    let own_failed = trails.len() - beaconed;
    let failed_elsewhere = stops.unconfirmed.saturating_sub(failed_before).saturating_sub(own_failed);
    let unconfirmed = own_failed + failed_elsewhere + stops.under_way;
    let total = trails.len() + elsewhere;
    if unconfirmed == 0 {
        Ok(total)
    } else {
        Err(format!(
            "{} of {} audit trail(s) did not confirm a beacon for their last records within {} s",
            unconfirmed,
            total.max(unconfirmed),
            within.as_secs()
        ))
    }
}

// ─── The operator's tools ───────────────────────────────────────────────────

const COMMAND_USAGE: &str = "\
usage: engram-server audit verify DIR [--config FILE] [--data-dir DATA] [--beacons FILE]
       engram-server audit quarantine DIR [--config FILE] [--data-dir DATA] [--beacons FILE]
exit:  0 the chain stands (verify) or was set aside (quarantine); 1 it does not, is missing, or was not;
       2 a usage error; 3 (verify) it stands against beacons compared without the audit key";

/// The flags `audit verify DIR` and `audit quarantine DIR` take, each with a
/// value after it. [`command`] holds its command line to them before it reads
/// any (ledger L-1779): it read each by name and passed over the rest, so a
/// `--beacon FILE` misspelt verified as if no beacon file were named. The
/// docs gate holds the table to the flags [`command`] reads, both ways.
const AUDIT_FLAGS: &[(&str, Takes)] =
    &[("--config", Takes::Value), ("--data-dir", Takes::Value), ("--beacons", Takes::Value)];

/// `engram-server audit verify|quarantine DIR …`: what an operator runs when
/// the server refuses its audit chain. Neither starts a server. Returns the
/// process's exit code: 0 when the chain stands (verify) or was set aside
/// (quarantine), 1 when it does not, is missing, or was not, 2 for a usage
/// error, and 3 when verify found the chain standing against beacons it only
/// compared, without the audit key ([`verdict_code`]). An argument it does
/// not take — a flag other than `--config`, `--data-dir` and `--beacons`, each
/// with a value after it, a value after `=`, a flag
/// given twice or with nothing after it, a DIR anywhere but first — is a
/// usage error, refused by name before the configuration is read or the
/// chain touched. One the refusal does not repeat is named by its place on
/// the binary's command line, `engram-server audit verify DIR …`.
pub fn command(args: &[String]) -> i32 {
    // On the binary's command line `audit` stands first, the command second.
    command_at(args, 2)
}

/// [`command`], counting places from `first`: the place of `args[0]`, the
/// command, when a refusal names an argument it does not repeat by its
/// place (as [`arguments_taken`] counts). The binary's is 2, after `audit`.
/// A library caller whose own arguments `args` is (`engram::tools::audit`)
/// passes 1, so the place it is told is where it put the argument: counted
/// as on the binary's command line, a secret it pasted fifth of five was
/// named the sixth (ledger L-1779).
pub fn command_at(args: &[String], first: usize) -> i32 {
    let verify = match args.first().map(String::as_str) {
        Some("verify") => true,
        Some("quarantine") => false,
        _ => {
            engram_observe::log::block(engram_observe::log::Level::Info, COMMAND_USAGE);
            return 2;
        }
    };
    let what = if verify { "`audit verify`" } else { "`audit quarantine`" };
    // DIR stands after the command.
    if let Err(e) = arguments_taken(what, &args[1..], first + 1, &["DIR"], AUDIT_FLAGS) {
        engram_observe::log_line!("[engram-server] {e}");
        engram_observe::log::block(engram_observe::log::Level::Info, COMMAND_USAGE);
        return 2;
    }
    // A command line that goes on from the command with a flag gives no
    // DIR: the flag is not taken for one.
    let Some(dir) = args.get(1).filter(|a| !a.starts_with('-')) else {
        engram_observe::log_line!("[engram-server] {what} needs DIR, the chain's directory");
        engram_observe::log::block(engram_observe::log::Level::Info, COMMAND_USAGE);
        return 2;
    };
    let opt = |name: &str| {
        args.iter()
            .position(|a| a == name)
            .and_then(|i| args.get(i + 1))
            .map(PathBuf::from)
    };
    let sec = match opt("--config") {
        None => None,
        Some(p) => match SecurityConfig::load(&p) {
            Ok(s) => Some(s),
            Err(e) => {
                engram_observe::log_line!("[engram-server] {e}");
                return 2;
            }
        },
    };
    let dir = PathBuf::from(dir);
    let data = opt("--data-dir");
    let beacons = opt("--beacons");
    // Without --config, both take the built-in defaults: the trail of a
    // server started without one.
    if verify {
        verify_command(&dir, sec.as_ref(), data, beacons)
    } else {
        quarantine_command(&dir, sec.as_ref(), data, beacons)
    }
}

/// The trail a keyed command acts on: where the configuration places it, the
/// keys its audit key is held under, and the data directory, when one is
/// known. With no `[audit] dir` a chain is `DATA.audit` beside its data
/// directory, so `DATA` is read off `dir`'s name unless `data` says
/// otherwise; with no `[keys]` the audit key is in the keystore generated
/// beside `DATA`.
fn command_trail(
    sec: &SecurityConfig,
    dir: &Path,
    data: Option<PathBuf>,
) -> Result<(AuditPlace, KeySettings, Option<PathBuf>), String> {
    if !sec.audit.enabled {
        return Err("the configuration turns the audit trail off (`enabled = false` under [audit])".into());
    }
    let data = data.or_else(|| {
        let stem = dir.file_name()?.to_str()?.strip_suffix(".audit")?;
        (!stem.is_empty()).then(|| dir.with_file_name(stem))
    });
    let mut sec = sec.clone();
    sec.data_dir = data.clone();
    let place = sec.audit_place().ok_or_else(|| {
        format!(
            "the configuration names no [audit] dir, so its chain is DATA.audit beside a data \
             directory, and {} is not named so: give --data-dir DATA",
            dir.display()
        )
    })?;
    let keys = match (sec.keys, &data) {
        (Some(k), _) => k,
        (None, Some(d)) => crate::at_rest::default_keys(d),
        (None, None) => {
            return Err("the configuration has no [keys], so the audit key is in the keystore \
                        generated beside the data directory: give --data-dir DATA"
                .into());
        }
    };
    Ok((place, keys, data))
}

/// The key ring the configuration names — refused, rather than created, when
/// its keystore does not exist: the audit key is in it, and a new keystore
/// would hold a new key that opens nothing in the chain. `serving` for a
/// command that writes under it, which holds the key table as a server does;
/// a verifier reads it and writes nothing, so it runs beside a server.
pub fn existing_ring(k: &KeySettings, serving: bool) -> Result<Arc<KeyRing>, String> {
    existing_ring_in(k, None, serving)
}

/// [`existing_ring`] for a command that serves from the key table over the
/// data directory `data`: held to the witness of the table that directory
/// keeps, as a boot is ([`open_ring`]).
pub(crate) fn existing_ring_in(k: &KeySettings, data: Option<&Path>, serving: bool) -> Result<Arc<KeyRing>, String> {
    if matches!(k.custodian, KeyCustodian::Keystore) && !k.keystore.exists() {
        return Err(format!(
            "there is no keystore at {}: the audit key is held in it, and this command creates none",
            k.keystore.display()
        ));
    }
    ring_over(k, data, serving)
}

/// The audit trail an operator's command opens to put its own act on the
/// record when no server runs — a keystore ceremony (remediation plan M25).
pub struct CommandTrail {
    log: AuditLog,
}

impl CommandTrail {
    /// Open the trail `sec` places — with `sec.data_dir` the data directory
    /// the command was given — sealed under the audit key `ring` holds. It is
    /// opened BEFORE the act, so a trail that refuses stops the act with
    /// nothing changed. `None` when the configuration keeps no trail.
    pub fn open(sec: &SecurityConfig, ring: Arc<KeyRing>) -> Result<Option<CommandTrail>, String> {
        if !sec.audit.enabled {
            return Ok(None);
        }
        let place = sec.audit_place().ok_or_else(|| {
            "the configuration names no [audit] dir, so its audit trail is kept beside the data directory: \
             give --data-dir DATA, and the act is recorded in that trail"
                .to_string()
        })?;
        std::fs::create_dir_all(&place.dir).map_err(|e| format!("{}: {e}", place.dir.display()))?;
        let rng: Arc<dyn KeyRng> = Arc::new(SystemKeyRng::new());
        let cipher: Arc<dyn AuditCipher> =
            Arc::new(KeyRingCipher::new(ring, crate::unix_ms()).map_err(|e| format!("the audit key: {e}"))?);
        let log = AuditLog::open(
            &place.dir.join("audit.wal"),
            cipher,
            rng,
            retention(&sec.audit),
            Box::new(FileBeacons::new(&place.beacons)),
            sec.audit.beacon_every,
        )
        .map_err(|e| refusal(&place, &e))?
        .with_beacon_interval_ms(sec.audit.beacon_interval_secs.saturating_mul(1000));
        Ok(Some(CommandTrail { log }))
    }

    /// Record `event` durably, a server-level act, and publish a beacon
    /// over it. A ceremony of more than one act records each.
    pub fn record(&mut self, event: AuditEvent) -> Result<(), String> {
        self.log
            .record(crate::unix_ms(), SYSTEM_REALM, None, None, event)
            .map_err(|e| e.to_string())?;
        self.log.beacon_if_advanced().map_err(|e| e.to_string())?;
        Ok(())
    }

    /// [`CommandTrail::record`] for an act that follows it: where the trail
    /// refuses the record, the act is not made, and the trail says so behind
    /// it if it can. The refusal says it where it cannot, for the record may
    /// stand all the same.
    pub fn record_before(&mut self, event: AuditEvent) -> Result<(), String> {
        let at = self.log.len();
        let Err(why) = self.record(event) else {
            return Ok(());
        };
        if self.log.len() == at {
            return Err(why);
        }
        match self.record_corrected(at) {
            Ok(()) => Err(why),
            Err(_) => Err(format!(
                "{why} (its record {at} may stand on the trail all the same, with no record behind it that it was not \
                 done)"
            )),
        }
    }

    fn record_corrected(&mut self, at: u64) -> Result<(), String> {
        let correction = crate::unmade::correction(at);
        self.log.record(crate::unix_ms(), SYSTEM_REALM, None, None, correction).map(drop).map_err(|e| e.to_string())
    }
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

/// `audit verify DIR`: read the chain in `DIR` and change no byte of it —
/// every record's hash, then the chain against its latest beacon, whose MAC
/// is checked under the audit key, and where the chain starts. The beacons
/// and the key are where the configuration places them — `--config`, or
/// without it the built-in defaults, as a server started without one keeps
/// them. With `--beacons FILE` alone, the chain is compared against that
/// file and needs no key, and a chain that stands is said to stand
/// unauthenticated, in its exit code too ([`verdict_code`]). A chain file
/// that is not there is reported missing; a `DIR` that is not there is
/// refused as a usage error, since its beacons would judge the chain it does
/// not hold deleted — a mistyped path reported as tampering.
fn verify_command(
    dir: &Path,
    sec: Option<&SecurityConfig>,
    data: Option<PathBuf>,
    beacons: Option<PathBuf>,
) -> i32 {
    if !dir.is_dir() {
        engram_observe::log_line!(
            "[engram-server] {} is not a directory: no audit trail is there to verify",
            dir.display()
        );
        return 2;
    }
    let wal = dir.join("audit.wal");
    // The flags a quarantine of this chain would be given.
    let mut again = String::new();
    if let Some(c) = sec.and_then(|s| s.source.as_ref()) {
        again.push_str(&format!(" --config {}", c.display()));
    }
    if let Some(d) = &data {
        again.push_str(&format!(" --data-dir {}", d.display()));
    }
    if let Some(b) = &beacons {
        again.push_str(&format!(" --beacons {}", b.display()));
    }
    let named = beacons.is_some();
    let defaults = SecurityConfig::default();
    let (store_at, cipher) = match (sec, beacons) {
        (None, Some(b)) => (b, None),
        (sec, named) => {
            let keyed = command_trail(sec.unwrap_or(&defaults), dir, data).and_then(|(place, k, _)| {
                let ring = existing_ring(&k, false).map_err(|e| match sec {
                    Some(_) => e,
                    None => format!(
                        "{e}. Give the --config the server was started with, or --beacons FILE \
                         to compare the chain against its beacons without the key"
                    ),
                })?;
                let cipher = KeyRingCipher::existing(ring).map_err(|e| format!("the audit key: {e}"))?;
                Ok((named.unwrap_or(place.beacons), cipher))
            });
            match keyed {
                Ok((b, c)) => (b, Some(c)),
                Err(e) => {
                    engram_observe::log_line!("[engram-server] {e}");
                    return 2;
                }
            }
        }
    };
    // Without a configuration the beacons are looked for beside the chain,
    // where a server started without one keeps them; one started with a
    // configuration file keeps them in that file's directory. None there may
    // be only the wrong place, so no quarantine is offered on the strength of
    // it.
    let guessed = sec.is_none() && !named && !store_at.exists();
    let store = FileBeacons::new(&store_at);
    let report = verify_chain(&wal, Some(&store), cipher.as_ref().map(|c| c as &dyn AuditCipher));
    match report {
        Ok(r) => {
            print!("{}", describe(&wal, Some(&store_at), &r, (!guessed).then_some(again.as_str())));
            if guessed {
                println!(
                    "note:     there is no beacon file at {}, where a server started without \
                     --config keeps this chain's beacons. One started with a configuration file \
                     keeps them in that file's directory: give the --config it was started with",
                    store_at.display()
                );
            }
            verdict_code(&r)
        }
        Err(e) => {
            engram_observe::log_line!("[engram-server] {}: {e}", wal.display());
            1
        }
    }
}

/// `audit verify`'s exit code for what it found: [`VERIFY_STANDS`] only for
/// a chain that stands under the audit key, [`VERIFY_STANDS_UNAUTHENTICATED`]
/// for one that stands against beacons only compared without it, and
/// [`VERIFY_DOES_NOT_STAND`] otherwise — a missing chain included.
pub fn verdict_code(r: &ChainReport) -> i32 {
    match (r.stands(), r.authenticated()) {
        (true, true) => VERIFY_STANDS,
        (true, false) => VERIFY_STANDS_UNAUTHENTICATED,
        (false, _) => VERIFY_DOES_NOT_STAND,
    }
}

/// `audit verify`'s exit code for a chain that stands, its beacons
/// authenticated under the audit key.
pub const VERIFY_STANDS: i32 = 0;
/// `audit verify`'s exit code for a chain that does not stand, or is missing.
pub const VERIFY_DOES_NOT_STAND: i32 = 1;
/// `audit verify`'s exit code for a chain that stands against beacons that
/// were compared without the audit key (`--beacons` alone), not
/// authenticated: a forger's beacon for a cut chain compares as consistent.
pub const VERIFY_STANDS_UNAUTHENTICATED: i32 = 3;

/// The verifier's report, one finding a line. `again` is the flags a
/// quarantine of the chain would be given, when one is offered.
fn describe(wal: &Path, beacons: Option<&Path>, r: &ChainReport, again: Option<&str>) -> String {
    let mut out = format!("chain:    {}\n", wal.display());
    if r.missing {
        out.push_str(
            "MISSING:  there is no chain file. It is checked against its beacons as an empty chain: \
             if they attest records, it was deleted\n",
        );
    } else if r.anchor == engram_log::WalAnchor::genesis() {
        out.push_str("start:    genesis\n");
    } else {
        out.push_str(&format!(
            "start:    record {}, continuing from {}\n",
            r.anchor.first_seq,
            hex(&r.anchor.prev_hash)
        ));
    }
    if !r.missing {
        out.push_str(&format!(
            "verified: {} record(s), head {}\n",
            r.verified.0 - r.anchor.first_seq,
            hex(&r.verified.1)
        ));
    }
    match r.tail {
        WalTail::Broken { seq, offset } => out.push_str(&format!(
            "BROKEN:   record {seq}, at byte {offset}, fails its chain check and more of the \
             chain follows it: damaged or tampered with, not torn by a crash\n"
        )),
        WalTail::Torn { bytes } => out.push_str(&format!(
            "torn:     a final record of {bytes} byte(s) is incomplete — a crash mid-append; the \
             server discards it, and it was never acknowledged\n"
        )),
        WalTail::Clean => {}
    }
    let authenticated = r.anchor_named.is_some();
    match (r.beacon, beacons) {
        (None, _) | (_, None) => out.push_str(
            "beacon:   not checked — give --config (or --beacons) to check the chain against them\n",
        ),
        (Some(check), Some(path)) => {
            let how = if authenticated {
                "authenticated under the audit key"
            } else {
                "compared, NOT authenticated: authenticating a beacon needs the audit key (--config)"
            };
            let what = match check {
                BeaconCheck::Consistent => "the chain stands against the latest beacon".to_string(),
                BeaconCheck::NoBeacon => "there is no beacon".to_string(),
                BeaconCheck::Truncated { attested, found } => format!(
                    "TRUNCATED: the latest beacon attests {attested} entries and the chain holds {found}"
                ),
                BeaconCheck::Diverged { seq } => {
                    format!("REWRITTEN: entry {seq} is not the one the latest beacon attests")
                }
                BeaconCheck::Forged { len } => format!(
                    "FORGED: the latest beacon (at {len} entries) does not authenticate under the audit key"
                ),
                BeaconCheck::Rewound { highest, latest } => format!(
                    "ROLLED BACK: the last beacon attests {latest} entries and one before it attests \
                     {highest} — an older beacon was put back at the end of the file"
                ),
                BeaconCheck::Unreadable => {
                    "UNREADABLE: the beacon file's last complete line is not a beacon".to_string()
                }
            };
            out.push_str(&format!("beacon:   {what} ({}; {how})\n", path.display()));
        }
    }
    if r.anchor_named == Some(false) {
        out.push_str(
            "start:    NOT NAMED — no rotation or quarantine record in the chain names where it \
             starts: a prefix was dropped\n",
        );
    }
    // A missing chain that nothing attests is one a server has yet to start,
    // and starts there itself: nothing to quarantine.
    let unstarted = r.missing && r.holds();
    out.push_str(match (r.stands(), r.authenticated(), unstarted) {
        (true, true, _) => "verdict:  the chain stands\n",
        (true, false, _) => "verdict:  the chain stands against beacons compared without the audit key, not authenticated\n",
        (false, _, true) => "verdict:  there is no chain, and no beacon attests one: a server starts a new chain here\n",
        (false, _, false) => "verdict:  the chain does NOT stand\n",
    });
    if let (false, false, Some(again)) = (r.stands(), unstarted, again) {
        out.push_str(&format!(
            "          to keep it as evidence and start a new chain: engram-server audit \
             quarantine {}{again}\n",
            wal.parent().unwrap_or(wal).display()
        ));
    }
    out
}

/// The highest record any exporter has sent on: a new chain resumes above it,
/// so a collector never sees one sequence number twice. A syslog target's
/// cursor stands before lines the collector may have (ledger L-2766), none of
/// them [`syslog::AHEAD`] or more past it: a new chain resumes past those too,
/// for each of `exports` that is one, whether it has a cursor yet or not, and
/// for a cursor whose target `exports` does not name.
fn exported_floor(dir: &Path, exports: &[ExportTarget]) -> u64 {
    let mut at: BTreeMap<usize, u64> = exports
        .iter()
        .enumerate()
        .filter(|(_, t)| matches!(t, ExportTarget::Syslog { .. }))
        .map(|(i, _)| (i, 0))
        .collect();
    for e in std::fs::read_dir(dir).into_iter().flatten().flatten() {
        let name = e.file_name().to_string_lossy().to_string();
        let place = name.strip_prefix("export-").and_then(|n| n.strip_suffix(".cursor"));
        let saved = std::fs::read_to_string(e.path()).ok().and_then(|s| s.trim().parse().ok());
        if let (Some(place), Some(saved)) = (place.and_then(|p| p.parse().ok()), saved) {
            at.insert(place, saved);
        }
    }
    at.into_iter()
        .map(|(place, saved)| match exports.get(place) {
            Some(ExportTarget::Jsonl { .. }) => saved,
            _ => saved.saturating_add(syslog::AHEAD),
        })
        .max()
        .unwrap_or(0)
}

/// `audit quarantine DIR`: set the refused chain in `DIR` aside, byte for
/// byte, and start a new one whose first record names it — the explicit,
/// audited act that lets the server boot again. Needs the audit key, so the
/// configuration the server boots with, whose trail must be `DIR`; without
/// `--config`, the built-in defaults.
///
/// It sets aside a chain that does not stand against its beacons, so it must
/// be the chain's own beacons it judges by. Without `--config` it will not
/// assume them: when there are none where the built-in defaults keep them —
/// beside the chain — the server may well have kept them in its
/// configuration directory, and it refuses unless `--beacons` names them.
///
/// A chain deleted from under its beacons is quarantined too, with nothing
/// to set aside, and so is one missing beside beacons that do not stand. One
/// missing beside beacons a server would start over — none, or ones that
/// stand and attest no record — is refused, since the server starts a new
/// chain there itself.
fn quarantine_command(
    dir: &Path,
    sec: Option<&SecurityConfig>,
    data: Option<PathBuf>,
    beacons: Option<PathBuf>,
) -> i32 {
    let defaults = SecurityConfig::default();
    let configured = sec.is_some();
    let sec = sec.unwrap_or(&defaults);
    let a = &sec.audit;
    let run = || -> Result<String, String> {
        let (mut place, k, data) = command_trail(sec, dir, data)?;
        let same = |p: &Path| std::fs::canonicalize(p).map_err(|e| format!("{}: {e}", p.display()));
        if same(dir)? != same(&place.dir)? {
            return Err(format!(
                "{} is not the configuration's audit trail ({}): the quarantine publishes a beacon \
                 for the chain it starts, into that trail's beacons",
                dir.display(),
                place.dir.display()
            ));
        }
        match beacons {
            Some(b) => place.beacons = b,
            None if !configured && !place.beacons.exists() => {
                return Err(format!(
                    "there are no beacons at {b}, where a server started without --config keeps \
                     this chain's, so nothing was changed. A server started with a configuration \
                     file keeps them in that file's directory: run this with the --config it was \
                     started with. If it was started without one and its beacons are gone, say \
                     so by naming them: --beacons {b}",
                    b = place.beacons.display()
                ));
            }
            None => {}
        }
        // It seals its record under the audit key, so it holds the key table
        // as a boot does: to the witness its data directory keeps (the review
        // of the R4 review's F157.b). A keys directory put back whole from an
        // older copy is caught here — every live realm, the audit key's among
        // them, moved to a fresh generation before anything is sealed — and
        // its writes move the witness on with the table, so the next boot
        // finds the restore settled rather than hidden.
        let ring = existing_ring_in(&k, data.as_deref().filter(|d| d.is_dir()), true)?;
        let now = crate::unix_ms();
        let cipher: Arc<dyn AuditCipher> =
            Arc::new(KeyRingCipher::new(ring, now).map_err(|e| format!("the audit key: {e}"))?);
        let wal = dir.join("audit.wal");
        let store = FileBeacons::new(&place.beacons);
        let before = verify_chain(&wal, Some(&store), Some(cipher.as_ref())).map_err(|e| e.to_string())?;
        if before.stands() {
            return Err(format!(
                "{} stands — nothing to quarantine; the server starts over it as it is",
                wal.display()
            ));
        }
        // A chain that is not there beside beacons that stand and attest no
        // record — or no beacons at all — is one a server has yet to start:
        // it starts one there itself.
        if before.missing && before.holds() {
            return Err(format!(
                "there is no chain at {}, and no beacon attests one — nothing to quarantine; the server \
                 starts a new chain there",
                wal.display()
            ));
        }
        let rng: Arc<dyn KeyRng> = Arc::new(SystemKeyRng::new());
        let (_log, q) = AuditLog::quarantine(
            &wal,
            cipher,
            rng,
            retention(a),
            Box::new(store),
            a.beacon_every,
            now,
            exported_floor(dir, &a.export),
        )
        .map_err(|e| format!("the quarantine did not happen: {e}"))?;
        let mut out = match &q.moved_to {
            Some(to) => format!("quarantined: {}\n", to.display()),
            None => format!(
                "quarantined: {} was missing, deleted from under its beacons; nothing was set aside\n",
                wal.display()
            ),
        };
        match (q.broken, &q.moved_to) {
            (Some((seq, offset)), _) => out.push_str(&format!("  it broke at record {seq}, byte {offset}\n")),
            (None, Some(_)) => out.push_str("  every record verified; it was refused for its beacons or its start\n"),
            (None, None) => {}
        }
        out.push_str(&format!(
            "  the new chain resumes at record {}, continuing from {}\n",
            q.resumes_at,
            hex(&q.last_good_hash)
        ));
        if let Some(from) = q.skipped_from {
            out.push_str(&format!(
                "  no record is numbered {from} to {}: an export may have sent some of those numbers on\n",
                q.resumes_at - 1
            ));
        }
        if let Some(b) = &q.beacons_set_aside {
            out.push_str(&format!("  its beacons, which did not authenticate, were moved to {b}\n"));
        }
        out.push_str(
            "  the quarantine is the new chain's first record; the server starts over it now\n",
        );
        Ok(out)
    };
    match run() {
        Ok(out) => {
            print!("{out}");
            0
        }
        Err(e) => {
            engram_observe::log_line!("[engram-server] {e}");
            1
        }
    }
}

// ─── Exporters ──────────────────────────────────────────────────────────────

enum Sink {
    Stdout,
    File(std::fs::File),
    Syslog(syslog::Outbox),
}

/// The part of what is free on the chain's volume that records waiting for an
/// export may take: a quarter.
const UNSENT_FREE_DIVISOR: u64 = 4;

/// The bytes of the chain that may wait past their retention for an export:
/// what the setting says, or the share of this process's memory; and no more
/// than a quarter of the `free` bytes of the chain's volume, where that could
/// be read.
fn unsent_bound(max_mb: Option<u64>, free: Option<u64>) -> u64 {
    let share = max_mb.map_or_else(crate::auto_unsent_audit_bytes, |mb| mb.saturating_mul(1 << 20));
    free.map_or(share, |f| share.min(f / UNSENT_FREE_DIVISOR))
}

/// `free` as a line names it.
fn free_named(free: Option<u64>) -> String {
    free.map_or_else(|| "an unread number of".to_string(), |f| f.to_string())
}

/// Rotate `log`, keeping what `exporters` were not sent up to its bound
/// (ledger L-2766), and say what went without being sent. `free` reads what is
/// free on the chain's volume, as each rotation finds it. A trail that is not
/// exported rotates by its retention and its holds alone.
fn rotate_trail(
    log: &mut AuditLog,
    exporters: &[Exporter],
    now_ms: u64,
    max_mb: Option<u64>,
    free: &dyn Fn() -> Option<u64>,
    told: &mut Option<(bool, u64)>,
) -> Result<(), AuditError> {
    if exporters.is_empty() {
        return log.rotate(now_ms).map(|_| ());
    }
    let free = free();
    let max = unsent_bound(max_mb, free);
    let sent: Vec<u64> = exporters.iter().map(Exporter::sent).collect();
    let done = log.rotate_exported(now_ms, &sent, max)?;
    counters::EXPORT_UNSENT_BYTES.store(done.unsent_bytes, Ordering::Relaxed);
    counters::EXPORT_UNSENT_MAX_BYTES.store(max, Ordering::Relaxed);
    for &(target, from, below) in &done.lost {
        counters::EXPORT_LOST.fetch_add(below - from, Ordering::Relaxed);
        engram_observe::log_error!(
            "[engram-server] {} audit records {from} to {} are GONE from the chain and export target {target} was not \
             sent them: what waited for it past its retention came to {max} bytes, the most it may take ([audit] \
             export_unsent_max_mb, and a quarter of the {} bytes free on its volume). An `export_lost` record names \
             them",
            crate::unix_ms_tag(),
            below - 1,
            free_named(free)
        );
    }
    let chain = || log.entries_from(0).iter().map(stored_bytes).sum::<u64>();
    if let Some(line) = unsent_told(&done, max, free, chain, told, now_ms) {
        engram_observe::log_error!("[engram-server] {} {line}", crate::unix_ms_tag());
    }
    match done.unattested {
        Some(e) => Err(e),
        None => Ok(()),
    }
}

/// How long the operator's log goes without being told again of what waits
/// for an export near its bound, or past it.
const UNSENT_TOLD_AGAIN_MS: u64 = 3_600_000;

/// What to tell the operator of the records kept for an export past their
/// retention: that they are near the bound, from three quarters of it, before
/// any of them go; and that a legal hold has carried them past it, where
/// nothing goes and the chain grows until the export takes them or the hold
/// is released, with what the chain takes beside what its volume has free. As
/// it becomes so, and each hour that it stays so.
fn unsent_told(
    done: &Rotation,
    max: u64,
    free: Option<u64>,
    chain: impl FnOnce() -> u64,
    told: &mut Option<(bool, u64)>,
    now_ms: u64,
) -> Option<String> {
    let past = done.unsent_bytes > max;
    if done.unsent_bytes == 0 || (!past && done.unsent_bytes < max / 4 * 3) {
        *told = None;
        return None;
    }
    if told.is_some_and(|(was, at)| was == past && now_ms.saturating_sub(at) < UNSENT_TOLD_AGAIN_MS) {
        return None;
    }
    *told = Some((past, now_ms));
    let bytes = done.unsent_bytes;
    Some(if past {
        format!(
            "{bytes} bytes of audit records wait past their retention for an export, MORE THAN THE {max} they may \
             take: a legal hold keeps them, so none are let go of, and the chain grows on the disk and in memory \
             until the export takes them or the hold is released. The chain takes {} bytes, and its volume has {} \
             bytes free",
            chain(),
            free_named(free)
        )
    } else {
        format!(
            "{bytes} bytes of audit records wait past their retention for an export that has not taken them, of the \
             {max} they may take ([audit] export_unsent_max_mb, and a quarter of the {} bytes free on their volume): \
             at that, the oldest go without being sent",
            free_named(free)
        )
    })
}

struct Exporter {
    sink: Sink,
    cursor_path: PathBuf,
    /// The next record to hand the sink.
    next: u64,
    /// Where the cursor's file stands: behind `next` for syslog, by what its
    /// sender has yet to see stand with the collector.
    saved: u64,
    /// One past the last line handed to a syslog sender; 0 before the first.
    queued: u64,
    /// When the target began failing to deliver, in Unix milliseconds, or 0
    /// while it delivers — set by whoever delivers to it: the audit thread
    /// for a file or stdout, syslog's own sender for a collector.
    out_since: Arc<AtomicU64>,
    /// How long it may fail before the outage is recorded.
    outage_after_ms: u64,
    /// When the outage on the record began, or `None` while none is.
    recorded: Option<u64>,
}

/// What a delivery says of its target (remediation plan M34): one that
/// delivered is not out, and one that failed is out from its first failure.
fn delivered(out_since: &AtomicU64, ok: bool) {
    if ok {
        out_since.store(0, Ordering::Release);
    } else {
        out_from(out_since, crate::unix_ms());
    }
}

/// A target out from `at_ms`, unless it is out already. An attempt that
/// fails only after a wait — a connect or a handshake that timed out — is
/// out from when it began, not from when it gave up.
fn out_from(out_since: &AtomicU64, at_ms: u64) {
    let _ = out_since.compare_exchange(0, at_ms.max(1), Ordering::AcqRel, Ordering::Acquire);
}

impl Drop for Exporter {
    /// A trail that stops holds no target out any more.
    fn drop(&mut self) {
        if self.recorded.is_some() {
            counters::EXPORTS_OUT.fetch_sub(1, Ordering::Relaxed);
        }
    }
}

impl Exporter {
    fn new(t: &ExportTarget, cursor_path: PathBuf, outage_after_ms: u64) -> Result<Exporter, String> {
        let next = std::fs::read_to_string(&cursor_path)
            .ok()
            .and_then(|s| s.trim().parse().ok())
            .unwrap_or(0);
        let out_since = Arc::new(AtomicU64::new(0));
        let sink = match t {
            ExportTarget::Jsonl { path: None } => Sink::Stdout,
            ExportTarget::Jsonl { path: Some(p) } => {
                let file = std::fs::OpenOptions::new()
                    .create(true)
                    .append(true)
                    .open(p)
                    .map_err(|e| format!("{}: {e}", p.display()))?;
                // Its name too, where it was made here: what is forced to a
                // file no directory holds is gone with it. A directory that
                // cannot be synced costs only that.
                let _ = engram_log::sync_parent_dir(p);
                Sink::File(file)
            }
            ExportTarget::Syslog {
                address,
                tls,
                ca,
                server_name,
            } => Sink::Syslog(syslog::start(
                address.clone(),
                *tls,
                ca.clone(),
                server_name.clone(),
                Arc::clone(&out_since),
            )?),
        };
        Ok(Exporter {
            sink,
            cursor_path,
            next,
            saved: next,
            queued: 0,
            out_since,
            outage_after_ms,
            recorded: None,
        })
    }

    /// The record this target's outage is due, if one is (remediation plan
    /// M34): once as it passes its threshold, however long it lasts, and
    /// once as the target delivers again after that — counted, and the
    /// targets out kept, as each is due. A target that delivers between two
    /// passes of the thread and fails again is one outage.
    fn outage(&mut self, target: u32, now_ms: u64) -> Option<AuditEvent> {
        let since = self.out_since.load(Ordering::Acquire);
        match self.recorded {
            None if since != 0 && now_ms.saturating_sub(since) >= self.outage_after_ms => {
                self.recorded = Some(since);
                counters::EXPORT_OUTAGES.fetch_add(1, Ordering::Relaxed);
                counters::EXPORTS_OUT.fetch_add(1, Ordering::Relaxed);
                Some(AuditEvent::ExportOutage {
                    target,
                    out_ms: now_ms.saturating_sub(since),
                    recovered: false,
                })
            }
            Some(began) if since == 0 => {
                self.recorded = None;
                counters::EXPORTS_OUT.fetch_sub(1, Ordering::Relaxed);
                Some(AuditEvent::ExportOutage {
                    target,
                    out_ms: now_ms.saturating_sub(began),
                    recovered: true,
                })
            }
            _ => None,
        }
    }

    /// The first record the target has yet to be sent, as far as this knows:
    /// what a rotation keeps the chain from (ledger L-2766).
    fn sent(&self) -> u64 {
        match &self.sink {
            Sink::Syslog(to) => to.handed.below().max(self.saved),
            _ => self.next,
        }
    }

    /// Send on the records past the cursor that the chain's file holds
    /// durably ([`AuditLog::durable_len`]; L-1823), and move the cursor past
    /// them once the target took them. A record a sync that failed before
    /// the chain's fsync left past that, with the file still taking writes,
    /// waits for an fsync to reach it: sent on, a crash could take it from
    /// the chain while the collector kept it, under a sequence number the
    /// next record would be given.
    ///
    /// A file is forced to the disk, once for all the pass writes it, before
    /// the cursor is saved past them (ledger L-2766): saved first, a power
    /// loss could keep the cursor and take the lines. A syslog line its
    /// sender has no room for is offered again on the next pass, and the
    /// cursor follows what the sender saw stand with the collector.
    fn export(&mut self, log: &AuditLog, cipher: &dyn AuditCipher, subjects: SubjectExport) {
        if let Sink::Syslog(to) = &self.sink {
            let handed = to.handed.below();
            if handed > self.saved {
                save_position(&self.cursor_path, &mut self.saved, handed);
            }
        }
        let from = self.next.max(log.first_retained());
        let entries = log.entries_from(from);
        let durable = log.durable_len();
        let entries = &entries[..entries.partition_point(|e| e.seq < durable)];
        if entries.is_empty() {
            return;
        }
        let resolve = |p| log.resolve(p).map(|(i, s)| (i.to_string(), s.to_string()));
        let host = std::env::var("HOSTNAME").unwrap_or_default();
        let mut out = String::new();
        let mut last = from;
        for e in entries {
            let Ok(rec) = open_entry(cipher, e) else {
                continue;
            };
            let line = json_line(e, &rec, &resolve, subjects);
            match &self.sink {
                Sink::Syslog(to) => {
                    let frame = syslog_frame(&rec, &line, &host, std::process::id());
                    // Never so far past the saved position that a new chain
                    // could give the number again (`exported_floor`), however
                    // fast the sender takes them. With no line left to stand,
                    // all before this one was handed over, or is gone, or
                    // could not be read: the position is saved here first.
                    if e.seq >= self.saved.saturating_add(to.ahead) {
                        let standing = to.handed.below() < self.queued;
                        if standing || !save_position(&self.cursor_path, &mut self.saved, e.seq) {
                            break;
                        }
                    }
                    match to.lines.try_send(syslog::Line { seq: e.seq, frame }) {
                        Ok(()) => self.queued = e.seq + 1,
                        // No room now: the chain keeps it, and the next pass
                        // offers it again. The sender says whether its
                        // collector is out.
                        Err(TrySendError::Full(_)) => break,
                        // A sender that is gone delivers nothing again.
                        Err(TrySendError::Disconnected(_)) => {
                            delivered(&self.out_since, false);
                            break;
                        }
                    }
                }
                _ => {
                    out.push_str(&line);
                    out.push('\n');
                }
            }
            last = e.seq + 1;
        }
        let written = match &mut self.sink {
            Sink::Stdout => std::io::stdout().write_all(out.as_bytes()).and_then(|()| std::io::stdout().flush()),
            Sink::File(f) => f
                .write_all(out.as_bytes())
                .and_then(|()| force(f)),
            // Queued: the sender moves the position as they stand, and judges
            // its own outages.
            Sink::Syslog(_) => {
                self.next = last;
                return;
            }
        };
        if written.is_ok() {
            self.next = last;
            save_position(&self.cursor_path, &mut self.saved, last);
        }
        // A file or stdout delivers here, so its outage is judged here.
        delivered(&self.out_since, written.is_ok());
    }
}

/// Save the position `at` in the cursor at `path`, and say whether it is on
/// the disk, where `saved` stands then.
fn save_position(path: &Path, saved: &mut u64, at: u64) -> bool {
    let written = write_atomic(path, at.to_string().as_bytes()).is_ok();
    if written {
        *saved = at;
    }
    written
}

/// Force what an export file was written to the disk. What is not a file — a
/// pipe, a terminal — has no disk to force, and is refused if asked.
fn force(f: &std::fs::File) -> std::io::Result<()> {
    #[cfg(test)]
    if let Some(done) = FORCED.with(|hook| hook.borrow_mut().as_mut().map(|hook| hook())) {
        return done;
    }
    match f.metadata() {
        Ok(m) if !m.is_file() => Ok(()),
        _ => f.sync_data(),
    }
}

/// What a test has [`force`] do in place of the disk.
#[cfg(test)]
type ForceHook = Box<dyn FnMut() -> std::io::Result<()>>;

#[cfg(test)]
thread_local! {
    static FORCED: std::cell::RefCell<Option<ForceHook>> = const { std::cell::RefCell::new(None) };
}

mod syslog {
    //! RFC 5424 over TCP, RFC 6587 octet-counted, optionally TLS. Its own
    //! thread and a bounded backlog: a collector outage never blocks the
    //! chain, and lines kept in the backlog are re-sent on reconnect. Once
    //! it finds its trail stopped, the thread goes on delivering what it
    //! holds for [`OWED_AFTER_STOP`] at most, every wait on the collector cut
    //! to the time left, and ends. It finds the stop between attempts: one
    //! under way when the trail stopped ends first, within its own waits.
    //!
    //! RFC 6587 has no acknowledgement, so whether a collector takes what it
    //! is sent shows only in its connection (remediation plan M34): a write
    //! to a fresh connection lands in the kernel's buffer whether or not the
    //! collector will read it. A line counts as handed over once the
    //! connection it was written to has stayed up [`PROBATION`] after it;
    //! until then it stays in the backlog, and is sent again on the next
    //! connection if this one goes first. Handed over is not received:
    //! syslog has no acknowledgement.

    use std::collections::VecDeque;
    use std::io::{Read, Write};
    use std::net::{TcpStream, ToSocketAddrs};
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
    use std::sync::mpsc::{Receiver, RecvTimeoutError, SyncSender, TryRecvError, sync_channel};
    use std::time::{Duration, Instant};

    use rustls::pki_types::pem::PemObject;
    use rustls::pki_types::{CertificateDer, ServerName};

    use crate::config::Reference;

    /// The lines the sender holds, and as many again its channel does: past
    /// them a record waits on the chain (ledger L-2766).
    const BACKLOG: usize = 100_000;

    /// How far past its saved position a target is sent lines: what the
    /// sender's backlog holds, and what its channel holds. The position is
    /// saved once a pass of the trail, and both can reach the collector
    /// before the next, so it may hold any number up to this far past.
    pub(super) const AHEAD: u64 = (BACKLOG + BACKLOG) as u64;

    /// A record on its way to the collector.
    pub(super) struct Line {
        /// Its sequence number on the chain.
        pub(super) seq: u64,
        /// The frame to send.
        pub(super) frame: String,
    }

    /// What the sender and its trail tell each other.
    #[derive(Default)]
    pub(super) struct Handed {
        pub(super) below: AtomicU64,
        stopped: AtomicBool,
    }

    impl Handed {
        /// Every line below this was handed over: written to a connection
        /// that then stayed up for [`PROBATION`]. 0 before the first.
        pub(super) fn below(&self) -> u64 {
            self.below.load(Ordering::Acquire)
        }
    }

    /// The trail's end of the sender.
    pub(super) struct Outbox {
        pub(super) lines: SyncSender<Line>,
        pub(super) handed: Arc<Handed>,
        /// [`AHEAD`], or what a test says.
        pub(super) ahead: u64,
    }

    impl Drop for Outbox {
        /// A sender whose backlog is full takes nothing off its channel, and
        /// would not find it closed.
        fn drop(&mut self) {
            self.handed.stopped.store(true, Ordering::Release);
        }
    }

    /// How long a connect, a TLS handshake or a write may wait on the
    /// collector before the attempt has failed. Without it a collector that
    /// takes the connection and never answers the handshake holds the sender
    /// for good with nothing failed, and a connect to an address that never
    /// answers fails only when the system gives up on it, minutes later.
    /// Once the trail has stopped, no wait is longer than what is left of
    /// [`OWED_AFTER_STOP`].
    const IO_TIMEOUT: Duration = Duration::from_secs(10);

    /// How long a connection must stay up before the collector counts as back,
    /// and after a line before the line counts as handed over. A collector at its session limit, or a proxy with nothing
    /// behind it, takes the connection and closes it, and the first lines
    /// sent are written all the same.
    const PROBATION: Duration = Duration::from_secs(2);

    /// How long the sender waits after an attempt that failed.
    const RETRY: Duration = Duration::from_millis(500);

    /// How often a refusal that lasts is named to the operator again.
    const TOLD_AGAIN: Duration = Duration::from_secs(60);

    /// The words for the TLS refusal a write to the collector failed with,
    /// if it was one (ledger L-1888): a chain through a distrusted key, an
    /// expired or unverifiable certificate, one not for the name asked, as an
    /// operator reads them, where rustls hands back its own and webpki's
    /// names for them inside the write's error
    /// (`invalid peer certificate: Other(OtherError(CertDistrusted))`).
    fn tls_refusal(e: &std::io::Error) -> Option<&'static str> {
        let refused = e.get_ref()?.downcast_ref::<rustls::Error>()?;
        use rustls::{CertificateError as C, Error as E};
        Some(match refused {
            E::InvalidCertificate(C::Other(o))
                if o.0.downcast_ref::<webpki::Error>() == Some(&webpki::Error::CertDistrusted) =>
            {
                "a certificate on its chain holds a distrusted public key, an authority's whose private key is known \
                 (RUSTSEC-2026-0382)"
            }
            E::InvalidCertificate(C::Expired | C::ExpiredContext { .. }) => "its certificate has expired",
            E::InvalidCertificate(C::NotValidYet | C::NotValidYetContext { .. }) => "its certificate is not valid yet",
            E::InvalidCertificate(C::UnknownIssuer) => "its certificate's chain leads to no authority `ca` names",
            E::InvalidCertificate(C::NotValidForName | C::NotValidForNameContext { .. }) => {
                "its certificate is not for the name asked (`server_name`, or the address's host)"
            }
            E::InvalidCertificate(C::Revoked) => "its certificate is revoked",
            E::InvalidCertificate(_) => "its certificate does not verify",
            E::AlertReceived(_) => "it ended the handshake with an alert",
            _ => "its TLS handshake failed",
        })
    }

    /// Name a collector's refused TLS handshake to the operator's log, with
    /// why (ledger L-1888): once when the refusal starts, again when its
    /// reason changes, and [`TOLD_AGAIN`] after it was last told while it
    /// lasts. The trail's `export_outage` record says only that the target
    /// is out, so a certificate that expired or a key webpki distrusts looked
    /// there like a collector that was down.
    fn tell_refused(address: &str, e: &std::io::Error, told: &mut Option<(&'static str, Instant)>) {
        let Some(why) = tls_refusal(e) else {
            return;
        };
        if told.is_some_and(|(was, at)| was == why && at.elapsed() < TOLD_AGAIN) {
            return;
        }
        *told = Some((why, Instant::now()));
        engram_observe::log_line!(
            "[engram-server] audit export: the syslog collector at {} was refused at its TLS handshake: {}; what \
             the trail exports waits in the sender's backlog for it",
            address,
            why
        );
    }

    enum Conn {
        Plain(TcpStream),
        Tls(Box<rustls::StreamOwned<rustls::ClientConnection, TcpStream>>),
    }

    impl Conn {
        fn send(&mut self, line: &str) -> std::io::Result<()> {
            match self {
                Conn::Plain(s) => s.write_all(line.as_bytes()),
                Conn::Tls(s) => s.write_all(line.as_bytes()).and_then(|()| s.flush()),
            }
        }

        fn socket(&self) -> &TcpStream {
            match self {
                Conn::Plain(s) => s,
                Conn::Tls(s) => s.get_ref(),
            }
        }

        /// Hold every wait on the collector from here — a write, and the
        /// reads of a handshake still to finish — to `wait`.
        fn within(&self, wait: Duration) -> std::io::Result<()> {
            let wait = Some(wait.max(Duration::from_millis(1)));
            self.socket().set_write_timeout(wait)?;
            self.socket().set_read_timeout(wait)
        }

        /// Whether the collector still holds the connection, asked without
        /// waiting.
        fn alive(&mut self) -> bool {
            if self.socket().set_nonblocking(true).is_err() {
                return false;
            }
            let up = self.drain();
            self.socket().set_nonblocking(false).is_ok() && up
        }

        /// Read what the connection holds without waiting — a collector is
        /// never asked for anything, so what it sends is dropped — and say
        /// whether it is still up: not at the end of its stream, nor after
        /// an alert, a close or a reset.
        fn drain(&mut self) -> bool {
            let mut sink = [0u8; 4096];
            // Bounded: a collector that sends without end still holds it.
            for _ in 0..64 {
                let read = match self {
                    Conn::Plain(s) => s.read(&mut sink),
                    Conn::Tls(s) => {
                        let s = &mut **s;
                        match s.conn.read_tls(&mut s.sock) {
                            Ok(0) => Ok(0),
                            Ok(n) => match s.conn.process_new_packets() {
                                Ok(state) if !state.peer_has_closed() => {
                                    while matches!(s.conn.reader().read(&mut sink), Ok(m) if m > 0) {}
                                    Ok(n)
                                }
                                _ => Ok(0),
                            },
                            Err(e) => Err(e),
                        }
                    }
                };
                match read {
                    Ok(0) => return false,
                    Ok(_) => {}
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => return true,
                    Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
                    Err(_) => return false,
                }
            }
            true
        }
    }

    /// The connection the sender holds: when it was made, when the attempt
    /// that made it began, and whether it has stayed up past [`PROBATION`].
    struct Live {
        conn: Conn,
        opened: Instant,
        began_ms: u64,
        proven: bool,
    }

    /// How long the sender goes on trying to deliver what it still holds
    /// once its trail has stopped: past it, what is left is dropped, counted
    /// in `EXPORT_DROPPED`, and the sender ends — the collector's own copy
    /// shows the gap by `seq`, as for any line it never received.
    const OWED_AFTER_STOP: Duration = Duration::from_secs(30);

    /// Start the sender for the collector at `address`, which says in
    /// `out_since` when the collector began refusing what it is sent.
    pub(super) fn start(
        address: String,
        tls: bool,
        ca: Option<Reference>,
        server_name: Option<String>,
        out_since: Arc<AtomicU64>,
    ) -> Result<Outbox, String> {
        start_owing(address, tls, ca, server_name, out_since, OWED_AFTER_STOP).map(|(to, _)| to)
    }

    /// [`start`], going on for `owed` once its trail has stopped, and
    /// handing back the sender's thread.
    pub(super) fn start_owing(
        address: String,
        tls: bool,
        ca: Option<Reference>,
        server_name: Option<String>,
        out_since: Arc<AtomicU64>,
        owed: Duration,
    ) -> Result<(Outbox, std::thread::JoinHandle<()>), String> {
        let config = if tls {
            let mut roots = rustls::RootCertStore::empty();
            let pem = ca
                .ok_or("a TLS syslog target needs `ca`, the authority its collector is verified against")?
                .read()
                .map_err(|e| e.to_string())?;
            for c in CertificateDer::pem_slice_iter(&pem) {
                roots
                    .add(c.map_err(|e| e.to_string())?)
                    .map_err(|e| e.to_string())?;
            }
            Some(Arc::new(
                rustls::ClientConfig::builder_with_provider(Arc::new(
                    rustls::crypto::ring::default_provider(),
                ))
                .with_safe_default_protocol_versions()
                .map_err(|e| e.to_string())?
                .with_root_certificates(roots)
                .with_no_client_auth(),
            ))
        } else {
            None
        };
        let host = server_name.unwrap_or_else(|| {
            address
                .rsplit_once(':')
                .map_or(address.as_str(), |(h, _)| h)
                .trim_matches(['[', ']'])
                .to_string()
        });
        let (lines, rx) = sync_channel(BACKLOG);
        let handed = Arc::new(Handed::default());
        let seen = Arc::clone(&handed);
        let thread = std::thread::Builder::new()
            .name("audit-syslog".into())
            .spawn(move || run(address, host, config, rx, out_since, seen, owed))
            .map_err(|e| e.to_string())?;
        let to = Outbox {
            lines,
            handed,
            ahead: AHEAD,
        };
        Ok((to, thread))
    }

    /// A connection to the collector, made within `wait` at one of its
    /// addresses, whose writes — and handshake, which waits on the
    /// collector's answer — fail rather than wait longer. `wait` is
    /// [`IO_TIMEOUT`], or less once the trail has stopped; it does not bound
    /// the lookup of the collector's name.
    fn connect(address: &str, host: &str, config: &Option<Arc<rustls::ClientConfig>>, wait: Duration) -> Option<Conn> {
        let wait = wait.max(Duration::from_millis(1));
        let sock = address
            .to_socket_addrs()
            .ok()?
            .find_map(|a| TcpStream::connect_timeout(&a, wait).ok())?;
        let conn = match config {
            None => Conn::Plain(sock),
            Some(cfg) => {
                let name = ServerName::try_from(host.to_string()).ok()?;
                let conn = rustls::ClientConnection::new(Arc::clone(cfg), name).ok()?;
                Conn::Tls(Box::new(rustls::StreamOwned::new(conn, sock)))
            }
        };
        conn.within(wait).ok()?;
        Some(conn)
    }

    pub(super) fn run(
        address: String,
        host: String,
        config: Option<Arc<rustls::ClientConfig>>,
        rx: Receiver<Line>,
        out_since: Arc<AtomicU64>,
        handed: Arc<Handed>,
        owed: Duration,
    ) {
        let mut backlog: VecDeque<Line> = VecDeque::new();
        // When each of the lines at the backlog's front was written to the
        // connection: let go of, and counted handed over, once the connection
        // has stood [`PROBATION`] after it, and every one still here sent
        // again on the next connection if this one goes first.
        let mut sent: VecDeque<Instant> = VecDeque::new();
        let mut live: Option<Live> = None;
        // Why the operator's log was last told the collector's TLS handshake
        // was refused, and when, until it takes the trail again.
        let mut told: Option<(&'static str, Instant)> = None;
        // When the trail was first seen stopped, with lines still owed.
        let mut stopped: Option<Instant> = None;
        // What is left of `owed` once the trail has stopped: every wait on
        // the collector is held to it. Looked at only between attempts, an
        // attempt begun just before the end ran its whole wait past it.
        let left = |stopped: Option<Instant>| stopped.map(|at| owed.saturating_sub(at.elapsed()));
        loop {
            // With no room for another line, none is taken: it waits in the
            // channel, and past that on the chain.
            let came = if backlog.len() < BACKLOG {
                rx.recv_timeout(RETRY)
            } else if handed.stopped.load(Ordering::Acquire) {
                Err(RecvTimeoutError::Disconnected)
            } else {
                std::thread::sleep(RETRY);
                Err(RecvTimeoutError::Timeout)
            };
            match came {
                Ok(l) => backlog.push_back(l),
                Err(RecvTimeoutError::Timeout) => {}
                Err(RecvTimeoutError::Disconnected) if backlog.is_empty() => return,
                // The trail has stopped with lines still owed: tried at the
                // pace they were while it ran, for `owed`, and given up past
                // it, counted: the next start sends them from the chain, whose
                // cursor stands before them. Tried for as long as the collector stayed
                // away, the sender reconnected for the life of the process,
                // after its trail and its database were gone.
                Err(RecvTimeoutError::Disconnected) => {
                    let at = *stopped.get_or_insert_with(Instant::now);
                    if at.elapsed() >= owed {
                        let given_up = backlog.len() + rx.try_iter().count();
                        super::counters::EXPORT_DROPPED.fetch_add(given_up as u64, Ordering::Relaxed);
                        return;
                    }
                    std::thread::sleep(left(Some(at)).map_or(RETRY, |l| l.min(RETRY)));
                }
            }
            while backlog.len() < BACKLOG {
                match rx.try_recv() {
                    Ok(l) => backlog.push_back(l),
                    // Stopped, and found with the lines it owes: the attempt
                    // that follows is held to what is left already.
                    Err(TryRecvError::Disconnected) => {
                        stopped.get_or_insert_with(Instant::now);
                        break;
                    }
                    Err(TryRecvError::Empty) => break,
                }
            }
            if backlog.is_empty() {
                continue;
            }
            // Nothing is left to wait on once what is owed is up: the next
            // turn gives the lines up.
            let wait = match left(stopped) {
                None => IO_TIMEOUT,
                Some(l) if l.is_zero() => continue,
                Some(l) => l.min(IO_TIMEOUT),
            };
            // When the collector failed, if it did: a connection that never
            // delivered is out from the attempt that made it, and one that
            // did from when it failed.
            let mut failed_at = None;
            match live.as_mut() {
                Some(l) => {
                    // Read before the connection is looked at: it stood at
                    // least until then.
                    let now = Instant::now();
                    // A connection made before the stop waits no longer than
                    // what is left either.
                    if !l.conn.alive() || (stopped.is_some() && l.conn.within(wait).is_err()) {
                        failed_at = Some(if l.proven { crate::unix_ms() } else { l.began_ms });
                    } else {
                        if !l.proven && now.saturating_duration_since(l.opened) >= PROBATION {
                            l.proven = true;
                            super::delivered(&out_since, true);
                            if told.take().is_some() {
                                engram_observe::log_line!(
                                    "[engram-server] audit export: the syslog collector at {} takes the trail over \
                                     TLS again",
                                    address
                                );
                            }
                        }
                        while sent.front().is_some_and(|at| now.saturating_duration_since(*at) >= PROBATION) {
                            sent.pop_front();
                            if let Some(line) = backlog.pop_front() {
                                handed.below.store(line.seq + 1, Ordering::Release);
                            }
                        }
                    }
                }
                None => {
                    let began_ms = crate::unix_ms();
                    match connect(&address, &host, &config, wait) {
                        Some(conn) => {
                            live = Some(Live {
                                conn,
                                opened: Instant::now(),
                                began_ms,
                                proven: false,
                            });
                        }
                        None => failed_at = Some(began_ms),
                    }
                }
            }
            if let (None, Some(l)) = (failed_at, live.as_mut()) {
                while sent.len() < backlog.len() {
                    // Each write held to what is left, and none begun past it.
                    if let Some(w) = left(stopped) {
                        if w.is_zero() {
                            break;
                        }
                        if l.conn.within(w).is_err() {
                            failed_at = Some(if l.proven { crate::unix_ms() } else { l.began_ms });
                            break;
                        }
                    }
                    let began_ms = crate::unix_ms();
                    if let Err(e) = l.conn.send(&backlog[sent.len()].frame) {
                        tell_refused(&address, &e, &mut told);
                        failed_at = Some(if l.proven { began_ms } else { l.began_ms });
                        break;
                    }
                    sent.push_back(Instant::now());
                }
            }
            if let Some(at_ms) = failed_at {
                // Every line that had yet to stand with it is kept, and sent
                // again on the next connection: twice perhaps, skipped never.
                live = None;
                sent.clear();
                super::out_from(&out_since, at_ms);
                std::thread::sleep(left(stopped).map_or(RETRY, |l| l.min(RETRY)));
            }
        }
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::disallowed_methods)]

    use super::*;
    use std::sync::mpsc::sync_channel;
    use engram_audit::{AuditRecord, BEACON_INTERVAL_MS, Beacon, BeaconStore, Dropped, Held, MemoryBeacons, Party};
    use engram_crypto::{LocalCustodian, MemoryKeyTable};

    /// Beacons in memory that cannot be published while `down` is set — a
    /// beacon file on a full filesystem, say.
    struct Flaky {
        inner: MemoryBeacons,
        down: Arc<AtomicBool>,
    }

    impl BeaconStore for Flaky {
        fn publish(&mut self, b: Beacon) -> Result<(), AuditError> {
            if self.down.load(Ordering::SeqCst) {
                return Err(AuditError::Io("no space left on the beacons' device".into()));
            }
            self.inner.publish(b)
        }
        fn latest(&self) -> Result<Option<Beacon>, AuditError> {
            self.inner.latest()
        }
        fn set_aside(&mut self, suffix: &str) -> Result<Option<String>, AuditError> {
            self.inner.set_aside(suffix)
        }
    }

    fn trail(down: &Arc<AtomicBool>) -> AuditLog {
        let rng: Arc<dyn KeyRng> = Arc::new(SystemKeyRng::new());
        let ring = Arc::new(KeyRing::new(
            Arc::new(LocalCustodian::new(vec![(1, [5; 32])], Arc::clone(&rng))),
            Arc::new(MemoryKeyTable::new()) as Arc<dyn KeyTable>,
            Arc::clone(&rng),
            KeyRingConfig::default(),
        ));
        let cipher = Arc::new(KeyRingCipher::new(ring, 0).expect("the audit key"));
        let beacons = Flaky {
            inner: MemoryBeacons::default(),
            down: Arc::clone(down),
        };
        AuditLog::in_memory(cipher, rng, Retention::default(), Box::new(beacons), 100)
    }

    /// The beacons-beside-the-chain check compares filesystems as the
    /// keystore compares unlock material with the data, and a beacon file is
    /// not unlock material: the keystore's refusal of unlock material beside
    /// the data is not recorded for it. It once was, through
    /// `check_not_colocated`, so the simulation's coverage of that refusal
    /// could have been a beacon file's.
    #[test]
    fn a_beacon_file_beside_its_chain_is_not_recorded_as_unlock_material_beside_the_data() {
        let dir = std::env::temp_dir().join(format!("engram-beacons-beside-{}", std::process::id()));
        std::fs::create_dir_all(&dir).expect("mkdir");
        let place = AuditPlace {
            dir: dir.join("audit"),
            beacons: dir.join("audit.beacons"),
            config: None,
        };
        let (beside, trace) = engram_observe::with_trace(|| beacons_beside_the_chain(&place));
        let _ = std::fs::remove_dir_all(&dir);
        assert!(beside, "a beacon file in the chain's own directory is beside it");
        assert!(
            !trace.sometimes_hit().contains("keystore.refused unlock material beside the data"),
            "a beacon file beside its chain was recorded as unlock material beside the data: {:?}",
            trace.sometimes_hit()
        );
    }

    /// A trail whose clock beacon cannot be published is not attesting
    /// itself: past its last beacon, a cut would go unseen for as long as the
    /// failure lasts. So it refuses new records, as a failed fsync does,
    /// tries again on the thread's next pass rather than a minute later, and
    /// takes records again once a beacon is out.
    #[test]
    fn a_trail_whose_clock_beacon_fails_refuses_records_until_one_publishes() {
        let down = Arc::new(AtomicBool::new(false));
        let mut log = trail(&down);
        let refusing = AtomicBool::new(false);
        let mut attestation = Attestation::default();
        assert!(attestation.tick(&mut log, 0), "the first tick only starts the clock");
        log.record(1, Realm(0), None, None, AuditEvent::tls_refused()).expect("record");

        down.store(true, Ordering::SeqCst);
        let attesting = attestation.tick(&mut log, 60_000);
        settle(&refusing, true, true, attesting);
        assert!(!attesting, "a trail whose clock beacon failed says it attests itself");
        assert!(refusing.load(Ordering::SeqCst), "a trail that cannot attest itself takes records");
        let attesting = attestation.tick(&mut log, 60_500);
        settle(&refusing, true, true, attesting);
        assert!(refusing.load(Ordering::SeqCst), "the trail took records again while its beacons still fail");

        down.store(false, Ordering::SeqCst);
        let attesting = attestation.tick(&mut log, 61_000);
        settle(&refusing, true, true, attesting);
        assert!(attesting, "the failed beacon was not tried again on the next pass");
        assert!(!refusing.load(Ordering::SeqCst), "a trail whose beacon is out again still refuses");
        assert_eq!(log.check_beacon().expect("check"), BeaconCheck::Consistent);
    }

    /// A trail that stops writes its last batch and is gone: what its channel
    /// still holds after that is never written (remediation plan M34). A
    /// lazy event left there is a loss like any other, counted and reported
    /// on the trail's last record. A record its caller waits for is refused,
    /// never told it is durable — and under `fail_open`, where that caller
    /// goes on without it, it is reported too.
    ///
    /// The channel is deeper than the trail's batch, so a stop with more
    /// behind it than its pass takes is laid out at once.
    #[test]
    fn what_a_stopping_trail_leaves_in_its_channel_is_reported_on_its_last_record() {
        const LEFT: u64 = 4;
        for fail_open in [false, true] {
            let dir = std::env::temp_dir().join(format!("engram-trail-left-{}-{fail_open}", std::process::id()));
            let _ = std::fs::remove_dir_all(&dir);
            std::fs::create_dir_all(&dir).expect("mkdir");
            let rng: Arc<dyn KeyRng> = Arc::new(SystemKeyRng::new());
            let ring = Arc::new(KeyRing::new(
                Arc::new(LocalCustodian::new(vec![(1, [5; 32])], Arc::clone(&rng))),
                Arc::new(MemoryKeyTable::new()) as Arc<dyn KeyTable>,
                Arc::clone(&rng),
                KeyRingConfig::default(),
            ));
            let cipher: Arc<dyn AuditCipher> = Arc::new(KeyRingCipher::new(ring, 0).expect("the audit key"));
            let wal = dir.join("audit.wal");
            let mut log = AuditLog::open(
                &wal,
                Arc::clone(&cipher),
                rng,
                Retention::default(),
                Box::new(MemoryBeacons::default()),
                100,
            )
            .expect("a new chain");
            let first = log.record(1, Realm(0), None, None, AuditEvent::tls_refused()).expect("record");
            let msg = |connection: u64, done: Option<Answer>| {
                Cmd::Record(Msg {
                    at_ms: 2,
                    realm: Realm(3),
                    actor: None,
                    connection: Some(connection),
                    event: AuditEvent::session_opened(false),
                    share: None,
                    claim: None,
                    done,
                    act: None,
                    offered_us: crate::mono_micros(),
                })
            };
            let (tx, rx) = sync_channel(16);
            let (asked, answered) = channel();
            tx.send(Cmd::Stop(asked)).expect("stop");
            // The stop's pass takes one; the rest are left.
            for i in 0..=LEFT {
                tx.send(msg(10 + i, None)).expect("lazy");
            }
            let (done, waiting) = channel();
            tx.send(msg(99, Some(done))).expect("durable");
            let health = Health {
                refusing: Arc::new(AtomicBool::new(false)),
                paused: Arc::new(std::sync::Mutex::new(())),
                queue: 1,
                shares: Arc::new(Shares::new(1)),
                lazy_room: Arc::new(LazyRoom::new(1)),
                repeats: Arc::new(RepeatCounts::new()),
                log_refused: Arc::default(),
                answered: Arc::default(),
                sync_delay: Arc::default(),
                losses: Arc::new(std::sync::Mutex::new(Losses {
                    durable: first,
                    dropped: 0,
                    since: first,
                    after_stop: 0,
                })),
                fail_open,
                rotate_every_ms: crate::config::DEFAULT_ROTATION_INTERVAL_SECS * 1000,
                unsent_max_mb: None,
                fail_sync: Arc::default(),
                fail_beacon: Arc::default(),
                cut_syncs_short: Arc::default(),
                fail_made_for: Arc::default(),
                table_writes: Arc::default(),
                table_bytes: Arc::default(),
                table_most: Arc::default(),
                batches: Arc::default(),
            };
            let lazy_before = counters::LAZY_DROPPED.load(Ordering::Relaxed);
            run(log, rx, Arc::clone(&cipher), Vec::new(), SubjectExport::Pseudonymous, TableFiles::new(&dir), dir.clone(), health);
            assert_eq!(answered.try_recv(), Ok(true), "the stop was not answered with its beacon");
            assert!(
                matches!(waiting.try_recv(), Err(std::sync::mpsc::TryRecvError::Disconnected)),
                "a record left in a stopped trail's channel was answered rather than refused"
            );
            assert!(
                matches!(tx.try_send(msg(100, None)), Err(TrySendError::Disconnected(_))),
                "a stopped trail's channel still takes records nothing will read"
            );
            let (_, entries, _) = engram_log::Wal::open_anchored(&wal).expect("read the chain");
            let _ = std::fs::remove_dir_all(&dir);
            let records: Vec<AuditRecord> = entries.iter().map(|e| open_entry(cipher.as_ref(), e).expect("open")).collect();
            assert_eq!(records.len(), 3, "the first record, the one the stop's pass took, and the report: {records:#?}");
            assert_eq!(records[1].connection, Some(10), "the stop's pass did not take the first behind it");
            assert_eq!(
                records[2].dropped,
                Some(Dropped {
                    events: LEFT + u64::from(fail_open),
                    since: first + 1,
                }),
                "fail_open {fail_open}: the trail's last record does not report what its stop left behind: {:#?}",
                records[2]
            );
            assert!(
                counters::LAZY_DROPPED.load(Ordering::Relaxed) >= lazy_before + LEFT,
                "the lazy events a stop left behind are not counted"
            );
        }
    }

    /// A repetition is counted only behind a first the trail has taken. Two
    /// connections refused for one cause at once both reach the tracking
    /// before either's first is on the channel; if the second were counted
    /// and the first then refused — its share full — every repetition after
    /// it would be answered at once with no record of the interval anywhere.
    #[test]
    fn a_repetition_is_never_counted_behind_a_first_the_trail_has_not_taken() {
        let r = RepeatCounts::new();
        let failed = AuditEvent::auth_failed("basic", "the credentials did not verify");
        let key = || {
            let charge = Charge {
                share: AuditShare::unauthenticated("198.51.100.7"),
                repeats: Repeats::BySource("198.51.100.7"),
            };
            RepeatKey::new(&charge, Realm(0), None, &failed).expect("a failed login repeats")
        };
        let latest = || Latest {
            at_ms: 1,
            realm: Realm(0),
            actor: None,
            connection: Some(1),
            event: AuditEvent::auth_failed("basic", "the credentials did not verify"),
        };
        let first = |at: u64, why: &str| match r.see(key(), at, latest) {
            Seen::First(Some(p)) => p,
            Seen::First(None) => panic!("{why}: untracked"),
            Seen::Counted => panic!("{why}: counted"),
        };
        let one = first(1, "the interval's first");
        let two = first(2, "a repetition was counted behind a first the trail had not yet taken");

        // The second's first is refused, its share full: the tally goes, and
        // the first's being taken after it brings nothing back.
        r.forget(&two);
        r.taken(&one);
        let three = first(3, "a repetition was counted behind a first that was refused");

        // Taken, repetitions are counted behind it — and a claim the trail
        // overtook, refused late, does not undo the one it took.
        let four = first(4, "a repetition was counted before its first was taken");
        r.taken(&four);
        r.forget(&three);
        assert!(matches!(r.see(key(), 5, latest), Seen::Counted), "a repetition behind a taken first was not counted");

        // A first taken but not durable in time is given up too: the next is
        // the first again, and what was counted behind it is still written.
        r.forget(&four);
        let due = r.due(6, false);
        assert_eq!(due.iter().map(|(_, n)| *n).collect::<Vec<_>>(), vec![1], "the count behind a first given up was lost");
        first(7, "a repetition was counted behind a first not durable in time");
    }

    /// A record retrying never takes the room a share arriving needs
    /// (L-1179). Busy realms fill the queue to their bound, and one more
    /// realm arrives. A pass makes a busy realm's records durable, and what
    /// was refused before retries at once and takes the room the pass freed,
    /// as a client retrying every millisecond takes it first; then another
    /// realm arrives. With a place kept for each tenant, both arrivals take
    /// their places. Without places — a trail told nothing of its tenants —
    /// the first arrival is refused, its retry takes the freed room, and the
    /// second arrival is refused: the measured case, where refused arrivals
    /// retrying took the freed room ahead of new ones.
    #[test]
    fn a_record_retrying_never_takes_the_room_an_arriving_share_needs() {
        let arrivals_beside_a_retry = |told: bool| {
            let shares = Shares::new(8);
            if told {
                let _ = shares.served.set(engram_authz::RealmsServed::new(10_000));
            }
            let busy: Vec<AuditShare> = (100..108).map(|r| AuditShare::Realm(Realm(r))).collect();
            // Every busy realm takes what it may, until each is refused.
            for _ in 0..16 {
                for s in &busy {
                    let _ = shares.take(*s, false);
                }
            }
            assert!(busy.iter().all(|s| shares.take(*s, false).is_none()), "a busy realm was not at its bound");
            let (first, second) = (AuditShare::Realm(Realm(20)), AuditShare::Realm(Realm(21)));
            let arrived = shares.take(first, false);
            // A pass makes the first busy realm's records durable, and what
            // was refused retries at once: the first arrival, if it was
            // refused, and each busy realm.
            let held = lock(shares.realm_shard(Realm(100))).get(&Realm(100)).map_or(0, |h| h.records);
            shares.release(busy[0], held);
            let retried = if arrived.is_none() { shares.take(first, false) } else { None };
            for s in &busy[1..] {
                let _ = shares.take(*s, false);
            }
            (arrived, retried, shares.take(second, false))
        };
        let (arrived, _, second) = arrivals_beside_a_retry(true);
        assert_eq!(arrived, Some(Room::Place), "a realm arriving beside busy realms at their bound was refused");
        assert_eq!(second, Some(Room::Place), "a realm arriving after retries took the freed room was refused");
        let (arrived, retried, second) = arrivals_beside_a_retry(false);
        assert_eq!((arrived, retried.is_some()), (None, true), "the canary's fixture: no refused arrival retried into the freed room");
        assert_eq!(
            second, None,
            "the canary: with no places, a realm arriving after a retry took the freed room still found room, so \
             the assertion above could not fail"
        );
    }

    /// A record nobody waits for never takes the last room its share has
    /// (L-1936). A connection's opening is one, charged to its client's part
    /// of the share every client not yet logged on takes, and its LOGON then
    /// asks that part for room for the failure it may have to record. Where
    /// that part has room for three records or fewer, the opening took all
    /// one client may hold, and the connection's own LOGON was refused as
    /// the trail unavailable until the trail had made the opening durable: on
    /// a disk slower than the handshake, every LOGON of every connection. The
    /// part is that small under a queue of fewer than eight, and under the
    /// default 4,096 once fourteen realms hold records in the queue: each of
    /// its 64 groups of addresses then has room for three. A realm's share
    /// holding its place meets the queue in the same way for its next record.
    #[test]
    fn a_record_nobody_waits_for_never_takes_the_last_room_its_share_has() {
        // (queue, realms holding records in the queue)
        for (queue, busy) in [(4096, 14), (4096, 100), (1, 0), (2, 0), (3, 0), (4, 0), (5, 0), (7, 0), (8, 0), (64, 0), (4096, 0)] {
            let shares = Shares::new(queue);
            let _ = shares.served.set(engram_authz::RealmsServed::new(1_000));
            for r in 0..busy {
                let s = AuditShare::Realm(Realm(100 + r));
                assert_eq!(shares.take(s, false), Some(Room::Place), "the control: a busy realm's first record takes its place");
                assert_eq!(shares.take(s, false), Some(Room::Queue), "the control: a busy realm's second record is queued");
            }
            let client = AuditShare::unauthenticated("127.0.0.1");
            let mut lazy = 0;
            while shares.take(client, true).is_some() {
                lazy += 1;
                assert!(lazy <= queue, "a queue of {queue} took {lazy} records nobody waits for");
            }
            assert!(
                shares.has_room(client),
                "with a queue of {queue} and {busy} realms holding records in it, {lazy} record(s) nobody waits for \
                 left a client's part of the share no room for the failure its LOGON may have to record"
            );
            assert!(shares.take(client, false).is_some(), "with a queue of {queue}, the failure's record was refused");

            let realm = AuditShare::Realm(Realm(1));
            assert_eq!(shares.take(realm, false), Some(Room::Place), "the control: a realm's first record takes its place");
            let mut lazy = 0;
            while shares.take(realm, true).is_some() {
                lazy += 1;
                assert!(lazy <= queue, "a queue of {queue} took {lazy} of a realm's records nobody waits for");
            }
            assert!(
                shares.has_room(realm),
                "with a queue of {queue} and {busy} realms holding records in it, {lazy} of a realm's record(s) \
                 nobody waits for left it no room for the next its statements wait for"
            );
        }
    }

    /// Each share counts against its own tracking allowance: once the
    /// unauthenticated peers of one source group have used theirs, a realm's
    /// refusals, and another group's, are still tracked.
    #[test]
    fn each_share_has_its_own_tracking_allowance() {
        let r = RepeatCounts::new();
        let failed = AuditEvent::auth_failed("basic", "the credentials did not verify");
        let group = SourceGroup::of("10.0.0.1");
        let latest = || Latest {
            at_ms: 1,
            realm: Realm(0),
            actor: None,
            connection: None,
            event: AuditEvent::tls_refused(),
        };
        let mut tracked = 0;
        for i in 0..100_000u32 {
            let source = format!("10.{}.{}.{}", i >> 16, (i >> 8) & 0xff, i & 0xff);
            if SourceGroup::of(&source) != group {
                continue;
            }
            // Each its own peer's share: the allowance is the group's.
            let charge = Charge {
                share: AuditShare::unauthenticated(&source),
                repeats: Repeats::BySource(&source),
            };
            let key = RepeatKey::new(&charge, Realm(0), None, &failed).expect("repeats");
            if let Seen::First(Some(_)) = r.see(key, 1, latest) {
                tracked += 1;
            }
            if tracked > GROUP_REPEATS_TRACKED {
                break;
            }
        }
        assert_eq!(tracked, GROUP_REPEATS_TRACKED, "one source group tracked more than its allowance");
        let tenant = Charge {
            share: AuditShare::Realm(Realm(7)),
            repeats: Repeats::ByActor,
        };
        let denied = AuditEvent::denied("WRITE", engram_audit::SchemaName("7/1".into()), engram_audit::StatementDigest([0; 32]));
        let key = RepeatKey::new(&tenant, Realm(7), Some((Realm(7), "local", "tad")), &denied).expect("repeats");
        assert!(
            matches!(r.see(key, 1, latest), Seen::First(Some(_))),
            "a realm's refusal went untracked once one source group had used its allowance"
        );
    }

    /// An actor's refusals naming realm after realm are counted apart under
    /// a few of them, and together past those, filed under the system realm.
    #[test]
    fn an_actor_naming_realm_after_realm_is_counted_under_a_few_of_them() {
        let r = RepeatCounts::new();
        let charge = Charge {
            share: AuditShare::Realm(Realm(1)),
            repeats: Repeats::ByActor,
        };
        let denied = |n: u32| {
            AuditEvent::denied("ROTATE KEYS", engram_audit::SchemaName(n.to_string()), engram_audit::StatementDigest([0; 32]))
        };
        let mut firsts = 0;
        for n in 100..164u32 {
            let key = RepeatKey::new(&charge, Realm(n), Some((Realm(0), "local", "k1")), &denied(n)).expect("repeats");
            let latest = || Latest {
                at_ms: 1,
                realm: Realm(n),
                actor: Some((Realm(0), "local".into(), "k1".into())),
                connection: None,
                event: denied(n),
            };
            match r.see(key, 1, latest) {
                Seen::First(Some(p)) => {
                    firsts += 1;
                    r.taken(&p);
                }
                Seen::First(None) => panic!("realm {n}'s refusal went untracked"),
                Seen::Counted => {}
            }
        }
        assert_eq!(
            firsts,
            REALMS_COUNTED_APART + 1,
            "sixty-four refusals naming sixty-four realms were not counted under {REALMS_COUNTED_APART} realms and \
             one count for the rest"
        );
        let due = r.due(1, true);
        let elsewhere: Vec<_> = due.iter().filter(|(l, _)| l.realm == SYSTEM_REALM).collect();
        assert_eq!(elsewhere.len(), 1, "the realms past those counted apart are not one count");
        assert_eq!(elsewhere[0].1, 64 - REALMS_COUNTED_APART as u64 - 1, "the count filed under the system realm");
        assert_eq!(
            elsewhere[0].0.actor.as_ref().map(|a| a.0),
            Some(SYSTEM_REALM),
            "a count filed under the system realm names its actor as another realm's"
        );
    }

    /// One source's failed logins claiming two principals are two intervals
    /// (remediation plan M31): each principal's first is a record of its
    /// own, and each one's repetitions are its own count, naming it. Keyed on
    /// the source alone, a guess at a second account was counted into the
    /// first's record. And a source naming account after account is counted
    /// apart under a few of them and together past those, so naming a new
    /// account in every guess does not make each a record of its own.
    #[test]
    fn pre_authentication_refusals_are_counted_per_source_and_claimed_principal() {
        let r = RepeatCounts::new();
        let see = |source: &str, name: &str, at: u64| {
            let charge = Charge {
                share: AuditShare::unauthenticated(source),
                repeats: Repeats::BySource(source),
            };
            let event = AuditEvent::auth_failed("basic", "the credentials did not verify")
                .naming(Some(Party::source(source)), Some(Party::claimed("local", name)));
            let key = RepeatKey::new(&charge, SYSTEM_REALM, None, &event).expect("a failed login repeats");
            let latest = || Latest {
                at_ms: at,
                realm: SYSTEM_REALM,
                actor: None,
                connection: Some(at),
                event: event.clone(),
            };
            match r.see(key, at, latest) {
                Seen::First(Some(p)) => {
                    r.taken(&p);
                    true
                }
                Seen::First(None) => panic!("{name}'s failed login from {source} went untracked"),
                Seen::Counted => false,
            }
        };
        let claimed = |l: &Latest| {
            l.event.claimed().and_then(Party::named).map(|(_, subject)| subject.to_string()).unwrap_or_default()
        };

        // Two guesses at each of two accounts, in turn, from one address.
        let firsts: Vec<bool> =
            [("mallory", 1), ("eve", 2), ("mallory", 3), ("eve", 4)].iter().map(|&(n, at)| see("198.51.100.7", n, at)).collect();
        assert_eq!(
            firsts,
            vec![true, true, false, false],
            "one source's guesses at two accounts are not two intervals' firsts and their repetitions"
        );
        let mut counts: Vec<(String, u64)> = r.due(5, true).iter().map(|(l, n)| (claimed(l), *n)).collect();
        counts.sort();
        assert_eq!(
            counts,
            vec![("eve".to_string(), 1), ("mallory".to_string(), 1)],
            "each account's repetition is not its own count, naming it"
        );

        // A new account in every guess, from another address.
        let mut firsts = 0;
        for i in 0..64u64 {
            firsts += usize::from(see("203.0.113.9", &format!("user-{i}"), 10 + i));
        }
        assert_eq!(
            firsts,
            CLAIMS_COUNTED_APART + 1,
            "sixty-four guesses at sixty-four accounts were not counted under {CLAIMS_COUNTED_APART} of them and \
             one count for the rest"
        );
        let due = r.due(100, true);
        assert_eq!(due.len(), 1, "the accounts past those counted apart are not one count");
        assert_eq!(due[0].1, 64 - CLAIMS_COUNTED_APART as u64 - 1, "the count of the accounts past those apart");
        assert_eq!(claimed(&due[0].0), "user-63", "the count does not name the latest account it counts");
    }

    /// What a database is told when its trail's file refuses a write.
    type Told = Arc<std::sync::Mutex<Vec<String>>>;

    /// A trail over a new durable chain in `dir`, its thread running as
    /// [`start`] runs it with a clock beacon every `beacon_ms`, with the
    /// seams that fail its next batch's fsync and its file before the next
    /// clock beacon, and what its database is told when its file refuses a
    /// write. It writes no configuration record, and is none of the
    /// process's trails, so no other test's stop reaches it.
    fn served(
        dir: &Path,
        policy: FullPolicy,
        beacon_ms: u64,
    ) -> (AuditHandle, Arc<AtomicBool>, Arc<AtomicBool>, Told) {
        served_counting(dir, policy, beacon_ms, Arc::default())
    }

    /// [`served`], its thread counting the batches it appends and syncs in
    /// `batches`.
    fn served_counting(
        dir: &Path,
        policy: FullPolicy,
        beacon_ms: u64,
        batches: Arc<AtomicU64>,
    ) -> (AuditHandle, Arc<AtomicBool>, Arc<AtomicBool>, Told) {
        let cipher: Arc<dyn AuditCipher> = Arc::new(KeyRingCipher::new(a_ring(), 0).expect("the audit key"));
        served_beaconed(dir, policy, beacon_ms, batches, cipher, Box::new(MemoryBeacons::default()), 100)
    }

    /// [`served_counting`] under `cipher`, a beacon published to `beacons` after
    /// every `every` records.
    #[allow(clippy::too_many_arguments)]
    fn served_beaconed(
        dir: &Path,
        policy: FullPolicy,
        beacon_ms: u64,
        batches: Arc<AtomicU64>,
        cipher: Arc<dyn AuditCipher>,
        beacons: Box<dyn BeaconStore>,
        every: u64,
    ) -> (AuditHandle, Arc<AtomicBool>, Arc<AtomicBool>, Told) {
        const QUEUE: usize = 16;
        let _ = std::fs::remove_dir_all(dir);
        std::fs::create_dir_all(dir).expect("mkdir");
        let rng: Arc<dyn KeyRng> = Arc::new(SystemKeyRng::new());
        let log = AuditLog::open(
            &dir.join("audit.wal"),
            Arc::clone(&cipher),
            rng,
            Retention::default(),
            beacons,
            every,
        )
        .expect("a new chain")
        .with_beacon_interval_ms(beacon_ms);
        let (tx, rx) = channel();
        let (fail_sync, fail_beacon) = (Arc::new(AtomicBool::new(false)), Arc::new(AtomicBool::new(false)));
        let health = Health {
            refusing: Arc::new(AtomicBool::new(false)),
            paused: Arc::new(std::sync::Mutex::new(())),
            queue: QUEUE,
            shares: Arc::new(Shares::new(QUEUE)),
            lazy_room: Arc::new(LazyRoom::new(QUEUE)),
            repeats: Arc::new(RepeatCounts::new()),
            log_refused: Arc::default(),
            answered: Arc::default(),
            sync_delay: Arc::default(),
            losses: Arc::new(std::sync::Mutex::new(Losses {
                durable: 0,
                dropped: 0,
                since: 0,
                after_stop: 0,
            })),
            fail_open: policy == FullPolicy::FailOpen,
            rotate_every_ms: crate::config::DEFAULT_ROTATION_INTERVAL_SECS * 1000,
            unsent_max_mb: None,
            fail_sync: Arc::clone(&fail_sync),
            fail_beacon: Arc::clone(&fail_beacon),
            cut_syncs_short: Arc::default(),
            fail_made_for: Arc::default(),
            table_writes: Arc::default(),
            table_bytes: Arc::default(),
            table_most: Arc::default(),
            batches,
        };
        let trail = AuditHandle {
            tx: Arc::new(Channel::new(tx, Arc::clone(&health.shares))),
            policy,
            refusing: Arc::clone(&health.refusing),
            paused: Arc::clone(&health.paused),
            thread: Arc::default(),
            shares: Arc::clone(&health.shares),
            lazy_room: Arc::clone(&health.lazy_room),
            repeats: Arc::clone(&health.repeats),
            log_refused: Arc::clone(&health.log_refused),
            losses: Arc::clone(&health.losses),
            answered: Arc::clone(&health.answered),
            sync_delay: Arc::clone(&health.sync_delay),
            roll: SubjectRoll::new(engram_audit::DEFAULT_SUBJECTS_PER_TENANT),
            fail_sync: Arc::clone(&health.fail_sync),
            cut_syncs_short: Arc::clone(&health.cut_syncs_short),
            fail_made_for: Arc::clone(&health.fail_made_for),
        };
        let (subjects, owned) = (TableFiles::new(dir), dir.to_path_buf());
        let thread = std::thread::spawn(move || {
            run(log, rx, cipher, Vec::new(), SubjectExport::Pseudonymous, subjects, owned, health)
        });
        *lock(&trail.thread) = Some(thread);
        let told: Told = Arc::default();
        let heard = Arc::clone(&told);
        trail.on_log_refused(move |why| lock(&heard).push(why.to_string()));
        (trail, fail_sync, fail_beacon, told)
    }

    /// After a failed fsync the audit thread refuses records, and lives (the
    /// review of #28's minor 13). The chain's file latches the failure, as
    /// the data's write-ahead log does, and the next append panicked on it:
    /// the thread died with every record it had queued, and under the
    /// library's poison policy the process lived on beside a trail nothing
    /// read. Now the thread itself refuses the next lazy event and the next
    /// record a caller waits for — that caller is answered, not left to find
    /// the thread gone — and it still answers a stop, with no beacon, which
    /// its file cannot take. The database is told once.
    #[test]
    fn a_failed_audit_fsync_refuses_records_without_killing_the_writer() {
        let dir = std::env::temp_dir().join(format!("engram-trail-fsync-{}", std::process::id()));
        let (trail, fail_sync, _, told) = served(&dir, FullPolicy::FailClosed, BEACON_INTERVAL_MS);
        let wait = Duration::from_secs(10);
        trail
            .durable(Realm(3), None, Some(1), AuditEvent::tls_refused(), wait)
            .expect("a record before the failure is durable");

        fail_sync.store(true, Ordering::SeqCst);
        assert_eq!(
            trail.durable(Realm(3), None, Some(2), AuditEvent::tls_refused(), wait),
            Err(AuditUnavailable),
            "a record whose fsync failed was acknowledged"
        );
        assert_eq!(lock(&told).len(), 1, "the database was not told its trail's file refuses writes");

        // After the failure: a lazy event, then a record whose caller waits.
        trail.lazy(Realm(3), Some(3), AuditEvent::session_opened(false));
        let answered = trail
            .ticketed(Realm(3), None, Some(4), AuditEvent::tls_refused())
            .map(|ticket| ticket.recv_timeout(wait));
        assert!(
            matches!(answered, Ok(Ok(Err(_)))),
            "the audit thread did not answer the record after a failed fsync with a refusal: {answered:?}"
        );
        assert_eq!(
            trail.durable(Realm(3), None, Some(5), AuditEvent::tls_refused(), wait),
            Err(AuditUnavailable),
            "a record after a failed fsync was acknowledged"
        );
        assert!(!trail.available(), "a trail whose file refuses every write takes records");
        let thread = lock(&trail.thread).take().expect("the audit thread");
        assert!(!thread.is_finished(), "the audit thread ended after a failed fsync");

        assert!(!trail.stop(wait), "a stop's beacon was confirmed on a chain whose file refuses every write");
        assert!(thread.join().is_ok(), "the audit thread panicked after a failed fsync");
        assert_eq!(lock(&told).len(), 1, "the database was told more than once");
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A batch whose sync failed is not counted as appended and synced
    /// (security plan P6): it made nothing durable and cost no fsync, and
    /// counted, `engram_audit_batches_total` would show a failing trail
    /// syncing batches it never synced. The integration test of the same name
    /// fails the chain through a lock on its file, which only Windows
    /// enforces against a write; this one fails the sync through the fault
    /// seam, on every platform (ledger L-1099). It reads the trail's own
    /// count, which [`count_synced_batch`] moves with the metric in one
    /// place: every other test's trail moves the process-wide one.
    #[test]
    fn an_audit_batch_whose_sync_failed_is_not_counted_as_synced() {
        let dir = std::env::temp_dir().join(format!("engram-trail-unsynced-{}", std::process::id()));
        let batches = Arc::new(AtomicU64::new(0));
        let (trail, fail_sync, _, _) =
            served_counting(&dir, FullPolicy::FailClosed, BEACON_INTERVAL_MS, Arc::clone(&batches));
        let wait = Duration::from_secs(10);
        trail
            .durable(Realm(3), None, Some(1), AuditEvent::tls_refused(), wait)
            .expect("a record before the failure is durable");
        // Read and armed between two passes: none is under way while the
        // trail is paused, so every pass from here on meets the failure.
        let synced = {
            let _paused = trail.pause();
            fail_sync.store(true, Ordering::SeqCst);
            batches.load(Ordering::SeqCst)
        };
        assert!(synced >= 1, "the control: the batch that made a record durable was not counted");

        assert_eq!(
            trail.durable(Realm(3), None, Some(2), AuditEvent::tls_refused(), wait),
            Err(AuditUnavailable),
            "a record whose fsync failed was acknowledged"
        );
        let thread = lock(&trail.thread).take().expect("the audit thread");
        assert!(!trail.stop(wait), "a stop's beacon was confirmed on a chain whose sync failed");
        assert!(thread.join().is_ok(), "the audit thread panicked after a failed fsync");
        let counted = batches.load(Ordering::SeqCst);
        let _ = std::fs::remove_dir_all(&dir);
        assert_eq!(
            counted,
            synced,
            "{} batch(es) were counted as appended and synced after the chain's sync failed",
            counted - synced
        );
    }

    /// The release thread waits on every held batch's records at once
    /// (remediation plan L14), and the trail wakes it when it answers them:
    /// a batch whose record the trail writes after the batch was held is
    /// released then, while an earlier batch whose record never answers is
    /// still held — not when that earlier batch's wait runs out.
    #[test]
    fn a_slow_audit_ticket_does_not_delay_a_later_completed_one() {
        let dir = std::env::temp_dir().join(format!("engram-trail-release-{}", std::process::id()));
        let (trail, _, _, _) = served(&dir, FullPolicy::FailClosed, BEACON_INTERVAL_MS);
        let wait = Duration::from_secs(10);
        let ctl = crate::control::Control::new();
        let release = crate::spawn_audit_release(&ctl, None, true, trail.answered(), Arc::default());
        let hold = |reply: Sender<Vec<u8>>, id: u64, ticket| crate::AuditHold {
            job: crate::FlushJob {
                out: vec![(crate::ReplyTo::new(reply), (0, b"reply".to_vec()))],
                outstanding: Arc::new(AtomicUsize::new(1)),
                times: Vec::new(),
            },
            ids: vec![id],
            tickets: vec![(
                id,
                engram_bolt::HeldTicket {
                    kind: engram_bolt::TicketKind::AuthFailed,
                    answer: ticket,
                },
            )],
            via_flusher: false,
        };
        let (_unanswered, never) = channel::<Result<u64, String>>();
        let (slow_tx, slow_rx) = channel();
        release.send(hold(slow_tx, 1, never)).expect("the release thread runs");
        // The trail stalls while the second batch is held, so its record is
        // answered after the release thread has looked at its ticket.
        let paused = trail.pause();
        let ticket = trail
            .ticketed(Realm(3), None, Some(2), AuditEvent::tls_refused())
            .expect("the trail takes the record");
        let (done_tx, done_rx) = channel();
        release.send(hold(done_tx, 2, ticket)).expect("the release thread runs");
        std::thread::sleep(Duration::from_millis(200));
        drop(paused);
        assert_eq!(done_rx.recv_timeout(wait).expect("released"), b"reply".to_vec());
        assert!(
            slow_rx.try_recv().is_err(),
            "a reply whose record the trail made durable waited until an earlier batch's record had run out of time"
        );
        assert_eq!(slow_rx.recv_timeout(wait).expect("the slow batch"), Vec::<u8>::new());
        assert!(trail.stop(wait), "the trail did not stop");
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A chain's file that fails between batches is told to the database
    /// too (the review of L-182). On a quiet trail the first fsync to reach
    /// a failing disk is as often the clock beacon's as a batch's, and the
    /// hourly rotation's record, beacon and directory sync are others. The
    /// trail refuses every record after it, as after a batch's failed fsync,
    /// and its database is told once — not left up under `fail_closed`
    /// refusing every audited statement, or under `fail_open` recording
    /// nothing.
    #[test]
    fn a_file_that_fails_between_batches_tells_the_database_once() {
        let dir = std::env::temp_dir().join(format!("engram-trail-beacon-fsync-{}", std::process::id()));
        // A clock beacon on every pass that finds the chain advanced.
        let (trail, _, fail_beacon, told) = served(&dir, FullPolicy::FailClosed, 1);
        let wait = Duration::from_secs(10);
        trail
            .durable(Realm(3), None, Some(1), AuditEvent::tls_refused(), wait)
            .expect("a record before the failure is durable");

        // Nothing is queued: the next sync is the clock beacon's.
        fail_beacon.store(true, Ordering::SeqCst);
        let deadline = std::time::Instant::now() + wait;
        while trail.available() {
            assert!(std::time::Instant::now() < deadline, "a trail whose file failed went on taking records");
            std::thread::sleep(Duration::from_millis(10));
        }
        assert_eq!(
            lock(&told).len(),
            1,
            "the database was not told its trail's file refuses writes when it failed between batches"
        );
        assert_eq!(
            trail.durable(Realm(3), None, Some(2), AuditEvent::tls_refused(), wait),
            Err(AuditUnavailable),
            "a record after the clock beacon's failed fsync was acknowledged"
        );
        assert!(!trail.stop(wait), "a stop's beacon was confirmed on a chain whose file refuses every write");
        assert_eq!(lock(&told).len(), 1, "the database was told more than once");
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A refusal's repetitions are counted only behind a first the trail
    /// made durable (R4 audit-ops (4)). A first counts as taken once it is
    /// on the channel, so its repetitions are not each a record of their own
    /// while it waits for its batch. When that batch's fsync fails, the
    /// thread gives the first's claim up as it answers it: the next
    /// repetition within the interval is a first again — a record of its own,
    /// or under `fail_closed` refused with the trail — and never one counted
    /// behind a record that never was. Counted, it would have been answered
    /// `Ok(None)`, with no record of the interval anywhere.
    ///
    /// The tally itself is checked under both policies: under `fail_closed`
    /// a trail that has settled refuses the next repetition whether or not
    /// the claim was given up, so only `fail_open`'s answer tells them apart.
    #[test]
    fn a_repetition_is_not_counted_behind_a_first_whose_write_failed() {
        for policy in [FullPolicy::FailOpen, FullPolicy::FailClosed] {
            let dir = std::env::temp_dir().join(format!("engram-trail-first-{}-{policy:?}", std::process::id()));
            let (trail, fail_sync, _, _) = served(&dir, policy, BEACON_INTERVAL_MS);
            let wait = Duration::from_secs(10);
            let source = "198.51.100.9";
            let charge = || Charge {
                share: AuditShare::unauthenticated(source),
                repeats: Repeats::BySource(source),
            };
            let failed = || AuditEvent::auth_failed("basic", "the credentials did not verify");

            fail_sync.store(true, Ordering::SeqCst);
            let first = trail
                .ticketed_charged(charge(), Realm(0), None, Some(1), failed())
                .expect("a trail that has not failed takes the first")
                .expect("an interval's first is a record of its own");
            let answer = first.recv_timeout(wait);
            assert!(matches!(answer, Ok(Err(_))), "{policy:?}: the first's fsync did not fail: {answer:?}");
            // Given up before its caller heard: no tally waits on it.
            let key = RepeatKey::new(&charge(), Realm(0), None, &failed()).expect("a failed login repeats");
            assert!(
                !lock(&trail.repeats.shards[key.shard()]).tallies.contains_key(&key),
                "{policy:?}: the tally of a first whose write failed was kept, to count repetitions behind it"
            );

            let next = trail.ticketed_charged(charge(), Realm(0), None, Some(2), failed());
            assert!(
                !matches!(next, Ok(None)),
                "{policy:?}: a repetition was counted behind a first whose write failed"
            );
            drop(next);
            trail.stop(wait);
            let _ = std::fs::remove_dir_all(&dir);
        }
    }

    /// The queue of a trail [`flooded`] starts: the default.
    const FLOODED_QUEUE: usize = 4_096;

    /// A trail on disk with the default queue, the clock's beacon a minute
    /// apart, and the count of its subject table's writes; and the audit key
    /// its tables are sealed under.
    fn flooded(dir: &Path) -> (AuditHandle, Arc<AtomicU64>, Arc<dyn AuditCipher>) {
        const QUEUE: usize = FLOODED_QUEUE;
        let _ = std::fs::remove_dir_all(dir);
        std::fs::create_dir_all(dir).expect("mkdir");
        let rng: Arc<dyn KeyRng> = Arc::new(SystemKeyRng::new());
        let ring = Arc::new(KeyRing::new(
            Arc::new(LocalCustodian::new(vec![(1, [5; 32])], Arc::clone(&rng))),
            Arc::new(MemoryKeyTable::new()) as Arc<dyn KeyTable>,
            Arc::clone(&rng),
            KeyRingConfig::default(),
        ));
        let cipher: Arc<dyn AuditCipher> = Arc::new(KeyRingCipher::new(ring, 0).expect("the audit key"));
        let log = AuditLog::open(
            &dir.join("audit.wal"),
            Arc::clone(&cipher),
            rng,
            Retention::default(),
            Box::new(MemoryBeacons::default()),
            100,
        )
        .expect("a new chain");
        let (tx, rx) = channel();
        let writes = Arc::new(AtomicU64::new(0));
        let health = Health {
            refusing: Arc::new(AtomicBool::new(false)),
            paused: Arc::new(std::sync::Mutex::new(())),
            queue: QUEUE,
            shares: Arc::new(Shares::new(QUEUE)),
            lazy_room: Arc::new(LazyRoom::new(QUEUE)),
            repeats: Arc::new(RepeatCounts::new()),
            log_refused: Arc::default(),
            answered: Arc::default(),
            sync_delay: Arc::default(),
            losses: Arc::new(std::sync::Mutex::new(Losses {
                durable: 0,
                dropped: 0,
                since: 0,
                after_stop: 0,
            })),
            fail_open: false,
            rotate_every_ms: crate::config::DEFAULT_ROTATION_INTERVAL_SECS * 1000,
            unsent_max_mb: None,
            fail_sync: Arc::default(),
            fail_beacon: Arc::default(),
            cut_syncs_short: Arc::default(),
            fail_made_for: Arc::default(),
            table_writes: Arc::clone(&writes),
            table_bytes: Arc::default(),
            table_most: Arc::default(),
            batches: Arc::default(),
        };
        let trail = AuditHandle {
            tx: Arc::new(Channel::new(tx, Arc::clone(&health.shares))),
            policy: FullPolicy::FailClosed,
            refusing: Arc::clone(&health.refusing),
            paused: Arc::clone(&health.paused),
            thread: Arc::default(),
            shares: Arc::clone(&health.shares),
            lazy_room: Arc::clone(&health.lazy_room),
            repeats: Arc::clone(&health.repeats),
            log_refused: Arc::clone(&health.log_refused),
            losses: Arc::clone(&health.losses),
            answered: Arc::clone(&health.answered),
            sync_delay: Arc::clone(&health.sync_delay),
            roll: SubjectRoll::new(engram_audit::DEFAULT_SUBJECTS_PER_TENANT),
            fail_sync: Arc::clone(&health.fail_sync),
            cut_syncs_short: Arc::clone(&health.cut_syncs_short),
            fail_made_for: Arc::clone(&health.fail_made_for),
        };
        let (subjects, owned) = (TableFiles::new(dir), dir.to_path_buf());
        let sealing = Arc::clone(&cipher);
        let thread = std::thread::spawn(move || {
            run(log, rx, cipher, Vec::new(), SubjectExport::Pseudonymous, subjects, owned, health)
        });
        *lock(&trail.thread) = Some(thread);
        (trail, writes, sealing)
    }

    /// One source's failed logins guessing account after account are
    /// counted apart under a few of the principals they claim, and together
    /// past those (remediation plan M31), so a flood of them names a few
    /// parties an interval in the subject table — its source, the claims
    /// counted apart, and the first and the latest of the rest, the one a
    /// record of its own and the other its count's — never one for each guess:
    /// the table's bound is not what holds it, and a flood of guesses lets
    /// go no other party.
    #[test]
    fn a_flood_of_guesses_from_one_source_names_a_few_parties_an_interval() {
        const GUESSES: u64 = 256;
        let dir = std::env::temp_dir().join(format!("engram-trail-guess-flood-{}", std::process::id()));
        let (trail, _, cipher) = flooded(&dir);
        let source = "203.0.113.77";
        let charge = || Charge {
            share: AuditShare::unauthenticated(source),
            repeats: Repeats::BySource(source),
        };
        for i in 0..GUESSES {
            let guess = AuditEvent::auth_failed("basic", "the credentials did not verify")
                .naming(Some(Party::source(source)), Some(Party::claimed("local", &format!("user-{i}"))));
            trail
                .durable_charged(charge(), Realm(0), None, Some(i), guess, Duration::from_secs(10))
                .expect("a guess is recorded or counted");
        }
        assert!(trail.stop(Duration::from_secs(10)), "the trail did not stop");
        let parties = read_subject_table(&dir, cipher.as_ref()).expect("the parties are written at the stop");
        let _ = std::fs::remove_dir_all(&dir);
        assert!(
            parties.parties_held() <= CLAIMS_COUNTED_APART + 3,
            "{GUESSES} guesses from one source named {} parties: its source, the {CLAIMS_COUNTED_APART} claims counted \
             apart, and the first and the latest of the rest are all the trail names",
            parties.parties_held()
        );
    }

    /// A party is minted by what a client sends before it logs on: every
    /// connection from an address never seen names a new source, and every
    /// failed login from a new /64 a source and a claim. The trail rewrote
    /// its whole subject table — sealed, written, synced and renamed, its
    /// directory synced — on every pass that minted one, so a flood had every
    /// pass rewrite megabytes, and every record a caller waits for (a
    /// tenant's first refusal, an administrative statement's, refused past
    /// two seconds) waited behind it on the one audit thread. Parties are
    /// written at most every few seconds, and at the stop, however fast they
    /// are minted, and a record waited for through the flood — of
    /// connections and of failed logins from a new /64 each, claiming
    /// principals as long as a claim is kept — is durable in the first pass
    /// that begins after it is offered: the flood's events hold no more
    /// than their half of the channel, so it finds room, and a pass takes
    /// the whole channel.
    ///
    /// Held to the trail's passes, not to the two seconds an administrative
    /// statement waits: how long a pass takes is the host's. Beside other
    /// test binaries a waited record took 4.14 s in two runs, and in one
    /// full server suite 3.84 s at worst and 1.42 s at the median, where
    /// alone on the same host the median was some 150 ms (ledger L-1572;
    /// L-1422's A/B, 148.9 to 157.7 ms). The table's writes are counted,
    /// which no host's speed changes, and a pass that rewrote the table each
    /// time is what made the records slow.
    #[test]
    fn a_flood_of_new_sources_writes_the_subject_table_at_most_every_few_seconds() {
        let Flooded { during, worst, passes_waited } = through_a_flood("party-flood", None);
        // The first write at once, then at most one every few seconds; and
        // the subjects' own, for the realm's first key.
        assert!(during <= 3, "the subject table was written {during} times in {FLOOD:?} of new sources");
        assert!(!passes_waited.is_empty(), "no record was waited for through the flood");
        let late = passes_waited.iter().filter(|p| **p > 0).count();
        assert_eq!(
            late,
            0,
            "of {} records waited for through the flood, {late} were made durable past the first pass that began \
             after their offer (the latest {} passes past it; the worst took {worst:?})",
            passes_waited.len(),
            passes_waited.iter().max().copied().unwrap_or(0)
        );
    }

    /// The arm the lazy events' part of the channel ([`LazyRoom`]) is
    /// measured against, in the binary that runs the flood above: the same
    /// flood, with lazy events let hold the whole channel, as before they
    /// were held to half. Its waited records are offered as an
    /// administrative statement offers one, waiting for room and for the
    /// record to be durable ([`AuditHandle::durable`]), and timed from offer
    /// to durable; the flood above offers each with the trail held between
    /// two passes ([`AuditHandle::pause`], [`AuditHandle::ticketed`]), so
    /// it can count the passes it waited, and its times are not this arm's
    /// to compare with. It asserts nothing: its figures are the
    /// comparison's.
    #[test]
    #[ignore = "a measurement: the arm the lazy events' room is measured against; run with --ignored --nocapture"]
    fn a_flood_of_new_sources_with_lazy_events_holding_the_whole_channel() {
        let _ = through_a_flood("party-flood-whole", Some(FLOODED_QUEUE));
    }

    /// How long a flood of new sources lasts.
    const FLOOD: Duration = Duration::from_secs(3);

    /// What a flood of new sources did to a trail [`flooded`] starts: how
    /// often it wrote its subject table, how long a record waited for
    /// through the flood took to be durable at worst, and, where each was
    /// offered between two passes, how many passes after the first to begin
    /// it waited.
    struct Flooded {
        during: u64,
        worst: Duration,
        passes_waited: Vec<u64>,
    }

    /// Flood a trail [`flooded`] starts in a directory named by `tag` with
    /// connections and failed logins from a new /64 each, claiming
    /// principals as long as a claim is kept, for [`FLOOD`], waiting for a
    /// record of the server's own every 20 ms meanwhile — the lazy events
    /// held to `lazy_places` of the channel, or to the trail's own part of
    /// it, half — and say what it did, on stderr too.
    ///
    /// Held to their half, each record is offered with the trail held
    /// between two passes ([`AuditHandle::pause`]), so the first pass to
    /// begin after it is known exactly, and the pass that made it durable is
    /// read from the sequence number it is answered with
    /// ([`AuditHandle::delay_syncs`] is told each batch's end). Let hold the
    /// whole channel, the arm measured against, a record is offered as an
    /// administrative statement offers it, waiting for room.
    fn through_a_flood(tag: &str, lazy_places: Option<usize>) -> Flooded {
        let dir = std::env::temp_dir().join(format!("engram-trail-{tag}-{}", std::process::id()));
        let (trail, writes, _) = flooded(&dir);
        if let Some(places) = lazy_places {
            trail.hold_lazy_events_to(places);
        }
        // The chain's length as each batch's fsync began.
        let through: Arc<std::sync::Mutex<Vec<u64>>> = Arc::default();
        {
            let through = Arc::clone(&through);
            trail.delay_syncs(move |at| {
                lock(&through).push(at);
                Duration::ZERO
            });
        }
        let flooding = Arc::new(AtomicBool::new(true));
        let opened = Arc::new(AtomicU64::new(0));
        let flood = {
            let (trail, flooding, opened) = (trail.clone(), Arc::clone(&flooding), Arc::clone(&opened));
            std::thread::spawn(move || {
                let mut i = 0u64;
                while flooding.load(Ordering::Relaxed) {
                    let address = format!("2001:db8:{:x}:{:x}::1", i >> 16, i & 0xffff);
                    let event = if i.is_multiple_of(2) {
                        AuditEvent::session_opened_from(false, "socket").naming(Some(Party::source(&address)), None)
                    } else {
                        let claim = format!("{i:0>width$}", width = engram_audit::PARTY_BYTES);
                        AuditEvent::auth_failed("basic", "the credentials did not verify")
                            .naming(Some(Party::source(&address)), Some(Party::claimed("local", &claim)))
                    };
                    trail.lazy(Realm(0), Some(i), event);
                    i += 1;
                    opened.store(i, Ordering::Relaxed);
                }
            })
        };
        let started = std::time::Instant::now();
        let mut waits = Vec::new();
        let mut passes_waited = Vec::new();
        while started.elapsed() < FLOOD {
            let at = std::time::Instant::now();
            if lazy_places.is_some() {
                trail
                    .durable(Realm(3), None, Some(0), AuditEvent::privileged("TRACE"), Duration::from_secs(30))
                    .expect("a record waited for through the flood");
            } else {
                // No fsync begins while the trail is held: the next pass
                // to begin one is the first after the offer.
                let (first, ticket) = {
                    let _between = trail.pause();
                    let first = lock(&through).len() as u64;
                    let ticket = trail
                        .ticketed(Realm(3), None, Some(0), AuditEvent::privileged("TRACE"))
                        .expect("a record waited for through the flood finds room");
                    (first, ticket)
                };
                let seq = ticket
                    .recv_timeout(Duration::from_secs(30))
                    .expect("a record waited for through the flood is answered")
                    .expect("a record waited for through the flood is durable");
                let made = lock(&through).partition_point(|t| *t <= seq) as u64;
                passes_waited.push(made.saturating_sub(first));
            }
            waits.push(at.elapsed());
            std::thread::sleep(Duration::from_millis(20));
        }
        flooding.store(false, Ordering::Relaxed);
        flood.join().expect("the flood");
        let during = writes.load(Ordering::Relaxed);
        assert!(trail.stop(Duration::from_secs(30)), "the trail stopped without its beacon");
        waits.sort();
        let (median, worst) = (waits[waits.len() / 2], waits[waits.len() - 1]);
        let parties: Vec<PathBuf> = std::fs::read_dir(dir.join(PARTY_DIR))
            .map(|entries| entries.filter_map(|e| e.ok().map(|e| e.path())).collect())
            .unwrap_or_default();
        let table: u64 = segment_files(&dir.join(SEGMENTS_DIR))
            .expect("the segments")
            .into_iter()
            .map(|(_, path, _)| path)
            .chain(parties)
            .filter_map(|f| std::fs::metadata(f).ok())
            .map(|m| m.len())
            .sum();
        let held = lazy_places.map_or_else(|| format!("half of {FLOODED_QUEUE}"), |p| format!("{p} of {FLOODED_QUEUE}"));
        eprintln!(
            "{} connections and failed logins offered in {FLOOD:?}, lazy events held to {held} places: the subject \
             table ({table} bytes at the stop) written {during} times, a waited record durable in {median:?} \
             (median), {worst:?} (worst) over {} records",
            opened.load(Ordering::Relaxed),
            waits.len()
        );
        let _ = std::fs::remove_dir_all(&dir);
        Flooded {
            during,
            worst,
            passes_waited,
        }
    }

    /// A trail on disk in `dir` over `table`, as a start finds it there —
    /// sealed under `cipher`, the audit key, as an earlier build left it,
    /// its parties too when it holds any — with the default queue, the
    /// count of its subject table's writes and of the bytes they carried.
    fn over_a_table(
        dir: &Path,
        table: &Subjects,
        cipher: Arc<dyn AuditCipher>,
    ) -> (AuditHandle, Arc<AtomicU64>, Arc<AtomicU64>) {
        const QUEUE: usize = FLOODED_QUEUE;
        let _ = std::fs::remove_dir_all(dir);
        std::fs::create_dir_all(dir).expect("mkdir");
        let rng: Arc<dyn KeyRng> = Arc::new(SystemKeyRng::new());
        let sealed = cipher.seal(&table.encode(), SUBJECTS_BINDING).expect("seal the table");
        std::fs::write(dir.join(WHOLE_TABLE_FILE), sealed).expect("write the table");
        if table.parties_held() > 0 {
            let sealed = cipher.seal(&table.encode_parties(), PARTIES_BINDING).expect("seal the parties");
            std::fs::write(dir.join(PARTIES_FILE), sealed).expect("write the parties");
        }
        // Opened as a start opens it: moved into segments.
        let (subjects, files) = TableFiles::open(dir, cipher.as_ref()).expect("the table opens");
        assert!(!dir.join(WHOLE_TABLE_FILE).exists(), "a table written whole was left beside its segments");
        let log = AuditLog::open(
            &dir.join("audit.wal"),
            Arc::clone(&cipher),
            rng,
            Retention::default(),
            Box::new(MemoryBeacons::default()),
            100,
        )
        .expect("a new chain")
        .with_subjects(subjects);
        let (tx, rx) = channel();
        let (writes, bytes) = (Arc::new(AtomicU64::new(0)), Arc::new(AtomicU64::new(0)));
        let health = Health {
            refusing: Arc::new(AtomicBool::new(false)),
            paused: Arc::new(std::sync::Mutex::new(())),
            queue: QUEUE,
            shares: Arc::new(Shares::new(QUEUE)),
            lazy_room: Arc::new(LazyRoom::new(QUEUE)),
            repeats: Arc::new(RepeatCounts::new()),
            log_refused: Arc::default(),
            answered: Arc::default(),
            sync_delay: Arc::default(),
            losses: Arc::new(std::sync::Mutex::new(Losses {
                durable: 0,
                dropped: 0,
                since: 0,
                after_stop: 0,
            })),
            fail_open: false,
            rotate_every_ms: crate::config::DEFAULT_ROTATION_INTERVAL_SECS * 1000,
            unsent_max_mb: None,
            fail_sync: Arc::default(),
            fail_beacon: Arc::default(),
            cut_syncs_short: Arc::default(),
            fail_made_for: Arc::default(),
            table_writes: Arc::clone(&writes),
            table_bytes: Arc::clone(&bytes),
            table_most: Arc::default(),
            batches: Arc::default(),
        };
        let trail = AuditHandle {
            tx: Arc::new(Channel::new(tx, Arc::clone(&health.shares))),
            policy: FullPolicy::FailClosed,
            refusing: Arc::clone(&health.refusing),
            paused: Arc::clone(&health.paused),
            thread: Arc::default(),
            shares: Arc::clone(&health.shares),
            lazy_room: Arc::clone(&health.lazy_room),
            repeats: Arc::clone(&health.repeats),
            log_refused: Arc::clone(&health.log_refused),
            losses: Arc::clone(&health.losses),
            answered: Arc::clone(&health.answered),
            sync_delay: Arc::clone(&health.sync_delay),
            roll: SubjectRoll::new(engram_audit::DEFAULT_SUBJECTS_PER_TENANT),
            fail_sync: Arc::clone(&health.fail_sync),
            cut_syncs_short: Arc::clone(&health.cut_syncs_short),
            fail_made_for: Arc::clone(&health.fail_made_for),
        };
        let owned = dir.to_path_buf();
        let thread = std::thread::spawn(move || {
            run(log, rx, cipher, Vec::new(), SubjectExport::Pseudonymous, files, owned, health)
        });
        *lock(&trail.thread) = Some(thread);
        (trail, writes, bytes)
    }

    /// A pass that names one new identity writes that identity, and an
    /// erasure the part of the table that held the identity it erased — not
    /// the whole subject table — at 10,000 tenants (L-1614; the owner's item
    /// 48). Every pass that minted or erased a subject encoded, sealed and
    /// wrote the whole table on the one thread every tenant's records wait
    /// on: at the default limit 10,000 tenants may hold 100 million
    /// identities, an 11 GB table, and encoding ten million of them took a
    /// second. Asserted on the bytes the table's writes carried, which no
    /// host's speed changes.
    #[test]
    fn a_pass_that_names_one_new_identity_writes_it_and_not_the_whole_subject_table() {
        const TENANTS: u32 = 10_000;
        let dir = std::env::temp_dir().join(format!("engram-trail-table-writes-{}", std::process::id()));
        let rng = SystemKeyRng::new();
        let mut table = Subjects::new();
        for r in 1..=TENANTS {
            for i in 0..2 {
                table
                    .pseudonym(Realm(r), "https://idp.example", &format!("user-{i}@tenant-{r}.example"), &rng)
                    .expect("a subject");
            }
        }
        let whole = table.encode().len() as u64;
        let (trail, writes, bytes) = over_a_table(&dir, &table, table_cipher());
        let wait = Duration::from_secs(60);
        let mark = || (writes.load(Ordering::SeqCst), bytes.load(Ordering::SeqCst));
        // The bytes the table's writes carried since `since`, once one has.
        let written_since = |since: (u64, u64)| {
            let deadline = std::time::Instant::now() + wait;
            while writes.load(Ordering::SeqCst) == since.0 {
                assert!(std::time::Instant::now() < deadline, "the subject table was never written");
                std::thread::sleep(Duration::from_millis(10));
            }
            bytes.load(Ordering::SeqCst) - since.1
        };
        let before = mark();
        let fresh = (Realm(5_000), "https://idp.example", "fresh@tenant-5000.example");
        trail
            .durable(Realm(5_000), Some(fresh), Some(1), AuditEvent::auth_succeeded("oidc"), wait)
            .expect("a record naming a new identity is durable");
        let minted = written_since(before);
        assert!(
            minted < 4_096,
            "a pass that named one new identity wrote {minted} bytes of the subject table, a table of {whole} bytes \
             holding {} identities",
            2 * TENANTS
        );
        let before = mark();
        trail
            .erase_subject("https://idp.example", "user-0@tenant-7.example", wait)
            .expect("the erasure is confirmed");
        let erased = written_since(before);
        eprintln!(
            "[L-1614] {} identities of {TENANTS} tenants, a table of {whole} bytes: a pass that named one new identity \
             wrote {minted} bytes of it, and an erasure {erased}",
            2 * TENANTS
        );
        assert!(
            erased <= whole / 2,
            "an erasure of one identity wrote {erased} bytes of the subject table, a table of {whole} bytes"
        );
        assert!(trail.stop(wait), "the trail did not stop");
        let _ = std::fs::remove_dir_all(&dir);
    }

    // ─── The subject table's segments: what a crash leaves, and what it does not (L-1614) ──

    /// The issuer of the identities the segments' tests mint.
    const IDP: &str = "https://idp.example";

    /// Realm 1's identity `i`, in the segments' tests: a name long enough
    /// that 12,000 of them fill one segment and begin another.
    fn tenant_one(i: usize) -> String {
        format!("user-{i:05}@tenant-1.example")
    }

    /// A directory of its own for a segments' test, empty.
    fn table_dir(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("engram-table-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("mkdir");
        dir
    }

    /// The audit key of a ring of its own, which a segments' test seals and
    /// opens its table under.
    fn table_cipher() -> Arc<dyn AuditCipher> {
        Arc::new(KeyRingCipher::new(a_ring(), 0).expect("the audit key"))
    }

    /// Segment `n` of the subject table in the trail's directory `dir`.
    fn segment_of(dir: &Path, n: u32) -> PathBuf {
        dir.join(SEGMENTS_DIR).join(format!("{n:08}.seg"))
    }

    /// Where each whole frame of the segment at `path` lies, in order.
    fn frames_of(path: &Path) -> Vec<std::ops::Range<usize>> {
        let b = std::fs::read(path).expect("the segment");
        let mut out = Vec::new();
        let mut at = 0;
        while let Some(len) = b.get(at..at + 4).map(|l| u32::from_be_bytes(l.try_into().expect("4")) as usize) {
            if at + 4 + len > b.len() {
                break;
            }
            out.push(at..at + 4 + len);
            at += 4 + len;
        }
        out
    }

    fn file_len(path: &Path) -> u64 {
        std::fs::metadata(path).expect("the file").len()
    }

    /// The segments of `dir`'s subject table, by number.
    fn segment_numbers(dir: &Path) -> Vec<u32> {
        segment_files(&dir.join(SEGMENTS_DIR)).expect("the segments").into_iter().map(|(n, _, _)| n).collect()
    }

    /// A subject table in segments in the trail's directory `dir`, written
    /// pass by pass as a trail writes it: realm 1's 12,000 identities in one
    /// pass, which fill segment 1 and begin segment 2, then `second` of realm
    /// 2 and `third` of realm 3, a pass each — segment 2's frames 1 and 2.
    /// The table as written, and its files.
    fn a_table_in_segments(dir: &Path, cipher: &dyn AuditCipher) -> (Subjects, TableFiles) {
        let rng = SystemKeyRng::new();
        let mut t = Subjects::new();
        let mut files = TableFiles::new(dir);
        for i in 0..12_000 {
            t.pseudonym(Realm(1), IDP, &tenant_one(i), &rng).expect("a subject");
        }
        files.write_subjects(&mut t, cipher).expect("the first pass is written");
        for (r, name) in [(2, "second"), (3, "third")] {
            t.pseudonym(Realm(r), IDP, name, &rng).expect("a subject");
            files.write_subjects(&mut t, cipher).expect("a pass is written");
        }
        assert_eq!(segment_numbers(dir), [1, 2], "the fixture: the table is not in two segments");
        assert_eq!(frames_of(&segment_of(dir, 1)).len(), 1, "the fixture: segment 1 is not one frame");
        assert_eq!(frames_of(&segment_of(dir, 2)).len(), 3, "the fixture: segment 2 is not three frames");
        (t, files)
    }

    /// Whether `t` holds every identity [`a_table_in_segments`] wrote, and
    /// `third` as `third` says.
    fn holds_the_table(t: &Subjects, third: bool) -> bool {
        (0..12_000).all(|i| t.acts_under(Realm(1), IDP, &tenant_one(i)))
            && t.acts_under(Realm(2), IDP, "second")
            && t.acts_under(Realm(3), IDP, "third") == third
    }

    /// A frame a crash cut short at the end of the newest segment is cut off
    /// as the trail starts, which serves, its pseudonyms not resolving; and a
    /// later pass appends after the frames that stay, which the next start
    /// reads back. The newest frame of segment 2 is left at its length and
    /// half its bytes.
    #[test]
    fn a_frame_a_crash_cut_short_at_the_end_of_the_newest_segment_is_cut_off_and_the_trail_serves_on() {
        let dir = table_dir("torn-newest");
        let cipher = table_cipher();
        drop(a_table_in_segments(&dir, cipher.as_ref()));
        let newest = segment_of(&dir, 2);
        let last = frames_of(&newest)[2].clone();
        std::fs::OpenOptions::new()
            .write(true)
            .open(&newest)
            .and_then(|f| f.set_len((last.start + last.len() / 2) as u64))
            .expect("cut the newest frame short");
        let (mut t, mut files) = TableFiles::open(&dir, cipher.as_ref()).expect("a start over a frame a crash cut short");
        assert_eq!(file_len(&newest), last.start as u64, "the start did not cut the segment back to its last whole frame");
        assert!(holds_the_table(&t, false), "the start lost a whole frame's identities, or kept the torn frame's");
        let rng = SystemKeyRng::new();
        t.pseudonym(Realm(4), IDP, "fourth", &rng).expect("a subject");
        files.write_subjects(&mut t, cipher.as_ref()).expect("a pass after the start is written");
        let back = read_subject_table(&dir, cipher.as_ref()).expect("the table after a pass reads back");
        let _ = std::fs::remove_dir_all(&dir);
        assert!(holds_the_table(&back, false), "the table read back lost what it held");
        assert!(back.acts_under(Realm(4), IDP, "fourth"), "the pass after the start is not in the table read back");
    }

    /// A segment that is not the newest, cut short, refuses the start by
    /// name, and is left as it was: a crash leaves a frame part written only
    /// in the newest, so this is not one this server left.
    #[test]
    fn a_segment_cut_short_that_is_not_the_newest_refuses_the_start_by_name() {
        let dir = table_dir("torn-older");
        let cipher = table_cipher();
        drop(a_table_in_segments(&dir, cipher.as_ref()));
        let older = segment_of(&dir, 1);
        let cut = file_len(&older) - 10;
        std::fs::OpenOptions::new().write(true).open(&older).and_then(|f| f.set_len(cut)).expect("cut segment 1 short");
        let refused = TableFiles::open(&dir, cipher.as_ref()).map(|_| ());
        let kept = file_len(&older);
        let _ = std::fs::remove_dir_all(&dir);
        match refused {
            Err(why) => assert!(
                why.contains(&older.display().to_string()) && why.contains("not the newest"),
                "refused, but not naming the segment: {why}"
            ),
            Ok(()) => panic!("a start over an older segment cut short served"),
        }
        assert_eq!(kept, cut, "a refused start cut an older segment");
    }

    /// A frame moved to another place in its segment, or into another
    /// segment, refuses the start, naming the segment and the frame: each is
    /// sealed to its segment's number and its place ([`SEGMENT_BINDING`]),
    /// so a table put together from frames this server wrote, in an order it
    /// did not, does not open.
    #[test]
    fn a_frame_moved_to_another_place_or_another_segment_refuses_the_start_by_name() {
        let dir = table_dir("moved");
        let cipher = table_cipher();
        drop(a_table_in_segments(&dir, cipher.as_ref()));
        let (older, newest) = (segment_of(&dir, 1), segment_of(&dir, 2));
        let (one, two) = (std::fs::read(&older).expect("segment 1"), std::fs::read(&newest).expect("segment 2"));
        let frames = frames_of(&newest);
        // Segment 2's first two frames, swapped.
        let swapped = [&two[frames[1].clone()], &two[frames[0].clone()], &two[frames[2].clone()]].concat();
        // Segment 1's frame, put first in segment 2.
        let copied = [&one[..], &two[..]].concat();
        // Each shape: what each segment holds, and the segment the refusal names.
        let shapes = [
            ("two frames swapped", one.clone(), swapped, &newest),
            ("a frame of segment 1 put in segment 2", one.clone(), copied, &newest),
            // Each frame in its place, under the other segment's number.
            ("the two segments' files swapped", two.clone(), one.clone(), &older),
        ];
        let mut refusals = Vec::new();
        for (shape, first, second, named) in shapes {
            std::fs::write(&older, &first).expect("rewrite segment 1");
            std::fs::write(&newest, &second).expect("rewrite segment 2");
            refusals.push((shape, TableFiles::open(&dir, cipher.as_ref()).map(|_| ()), named.display().to_string()));
        }
        let _ = std::fs::remove_dir_all(&dir);
        for (shape, refused, named) in refusals {
            match refused {
                Err(why) => assert!(
                    why.contains(&named) && why.contains("frame 0"),
                    "{shape}: refused, but not naming the segment and the frame: {why}"
                ),
                Ok(()) => panic!("{shape}: a start over a frame in a place this server did not write it served"),
            }
        }
    }

    /// The end of the newest segment left zeros by a crash is cut off as the
    /// trail starts, which serves: the file's length can reach the disk
    /// before its bytes do, so a pass's frame cut short by a crash may be
    /// zeros where its bytes were to be, and zeros past it. Three shapes:
    /// zeros after the last whole frame; a frame's length and zeros where its
    /// bytes were to be; and the last frame's bytes zeros, its length kept.
    /// Each was refused with the frame's failure to open, and the server did
    /// not serve until an operator cut the file by hand.
    #[test]
    fn a_zero_filled_end_of_the_newest_segment_is_cut_off_as_a_crash_leaves_it() {
        let dir = table_dir("zeros");
        let cipher = table_cipher();
        drop(a_table_in_segments(&dir, cipher.as_ref()));
        let newest = segment_of(&dir, 2);
        let whole = std::fs::read(&newest).expect("segment 2");
        let last = frames_of(&newest)[2].clone();
        let length = u32::try_from(last.len() - 4).expect("a frame's length").to_be_bytes();
        let mut zeroed = whole.clone();
        zeroed[last.start + 4..].fill(0);
        let shapes: [(&str, Vec<u8>, usize, bool); 3] = [
            ("zeros after the last whole frame", [&whole[..], &[0u8; 4096][..]].concat(), whole.len(), true),
            (
                "a frame's length, and zeros where its bytes were to be",
                [&whole[..], &length[..], &vec![0u8; last.len() - 4][..]].concat(),
                whole.len(),
                true,
            ),
            ("the last frame's bytes zeros, its length kept", zeroed, last.start, false),
        ];
        let mut started = Vec::new();
        for (shape, bytes, cut, third) in shapes {
            std::fs::write(&newest, &bytes).expect("rewrite segment 2");
            let opened = TableFiles::open(&dir, cipher.as_ref()).map(|(t, _)| holds_the_table(&t, third));
            started.push((shape, opened, file_len(&newest), cut));
        }
        let _ = std::fs::remove_dir_all(&dir);
        for (shape, opened, len, cut) in started {
            match opened {
                Ok(held) => assert!(held, "{shape}: the start lost a whole frame's identities, or kept the torn frame's"),
                Err(why) => panic!("{shape}: a start over the newest segment's zero-filled end was refused: {why}"),
            }
            assert_eq!(len, cut as u64, "{shape}: the start did not cut the segment back to its last whole frame");
        }
    }

    /// Zeros a crash does not leave refuse the start by name, as any damage
    /// does: in a segment that is not the newest, or in a frame with a whole
    /// frame after it.
    #[test]
    fn zeros_in_an_older_segment_or_before_a_whole_frame_refuse_the_start_by_name() {
        let dir = table_dir("zeros-refused");
        let cipher = table_cipher();
        drop(a_table_in_segments(&dir, cipher.as_ref()));
        let (older, newest) = (segment_of(&dir, 1), segment_of(&dir, 2));
        let (one, two) = (std::fs::read(&older).expect("segment 1"), std::fs::read(&newest).expect("segment 2"));
        let middle = frames_of(&newest)[1].clone();
        let mut zeroed = two.clone();
        zeroed[middle.start + 4..middle.end].fill(0);
        let mut refusals = Vec::new();
        for (shape, path, bytes, named) in [
            ("zeros after segment 1's last frame", &older, [&one[..], &[0u8; 4096][..]].concat(), (&older, "frame 1")),
            ("segment 2's middle frame's bytes zeros", &newest, zeroed, (&newest, "frame 1")),
        ] {
            let was = std::fs::read(path).expect("the segment");
            std::fs::write(path, &bytes).expect("rewrite the segment");
            let refused = TableFiles::open(&dir, cipher.as_ref()).map(|_| ());
            let kept = std::fs::read(path).expect("the segment") == bytes;
            std::fs::write(path, &was).expect("put the segment back");
            refusals.push((shape, refused, kept, named.0.display().to_string(), named.1));
        }
        let _ = std::fs::remove_dir_all(&dir);
        for (shape, refused, kept, path, frame) in refusals {
            match refused {
                Err(why) => assert!(
                    why.contains(&path) && why.contains(frame),
                    "{shape}: refused, but not naming the segment and the frame: {why}"
                ),
                Ok(()) => panic!("{shape}: a start over zeros a crash does not leave served"),
            }
            assert!(kept, "{shape}: a refused start changed the segment");
        }
    }

    /// The table written whole as an earlier build wrote it, sealed under
    /// `cipher`, put in `dir` as `subjects.tbl`.
    fn write_whole(dir: &Path, cipher: &dyn AuditCipher, t: &Subjects) {
        let sealed = cipher.seal(&t.encode(), SUBJECTS_BINDING).expect("seal the table");
        std::fs::write(dir.join(WHOLE_TABLE_FILE), sealed).expect("write the table");
    }

    /// The files of a trail in `dir` as a start's move of a table written
    /// whole into them has them ([`TableFiles::open`]): their record says
    /// the trail is not yet this build's.
    fn a_move(dir: &Path) -> TableFiles {
        let mut files = TableFiles::new(dir);
        files.moved = false;
        files
    }

    /// The record of the table's files a start's move writes first, before
    /// any file it names, put in the trail's directory `dir`.
    fn put_a_moves_record(dir: &Path, cipher: &dyn AuditCipher) {
        let mut files = a_move(dir);
        files.dirty = true;
        files.commit(&Subjects::new(), cipher).expect("the record of the table's files");
    }

    /// A table an earlier build wrote whole, beside segments that a start's
    /// move of it into them left part written — a stop cut it short — is
    /// moved again: the next start serves the whole table, from segments
    /// alone, and removes it.
    #[test]
    fn a_whole_table_beside_segments_its_move_left_part_written_is_moved_again() {
        let dir = table_dir("move-cut-short");
        let cipher = table_cipher();
        let rng = SystemKeyRng::new();
        let mut whole = Subjects::new();
        for i in 0..12_000 {
            whole.pseudonym(Realm(1), IDP, &tenant_one(i), &rng).expect("a subject");
        }
        whole.pseudonym(Realm(2), IDP, "second", &rng).expect("a subject");
        write_whole(&dir, cipher.as_ref(), &whole);
        // The move, cut short part way through its second segment, its
        // record saying, as a start's move has it, that the trail is not yet
        // this build's.
        let mut moving = Subjects::decode(&whole.encode()).expect("the table");
        a_move(&dir).write_subjects(&mut moving, cipher.as_ref()).expect("the move's segments");
        let second = segment_of(&dir, 2);
        let cut = file_len(&second) / 2;
        std::fs::OpenOptions::new().write(true).open(&second).and_then(|f| f.set_len(cut)).expect("cut the move short");
        let opened = TableFiles::open(&dir, cipher.as_ref()).map(|(t, _)| t);
        let left = dir.join(WHOLE_TABLE_FILE).exists();
        let back = read_subject_table(&dir, cipher.as_ref());
        let _ = std::fs::remove_dir_all(&dir);
        let t = opened.expect("a start over a move cut short");
        assert!(t.holds_all_of(&whole) && whole.holds_all_of(&t), "the start does not serve the whole table");
        assert!(!left, "the whole table was left beside its segments");
        let back = back.expect("the segments the move wrote again");
        assert!(back.holds_all_of(&whole) && whole.holds_all_of(&back), "the segments do not hold the whole table");
    }

    /// A table written whole beside segments that hold what it does not
    /// refuses the start, naming both, and both are left as they were. They
    /// are not a move a stop cut short: a build that keeps the table whole —
    /// the 0.3.0 candidate, which reads no segment — started over a trail
    /// this build had served, with an empty table, and wrote its own. The
    /// start removed the segments to move it into them again, and with them
    /// every pseudonym they resolved and every tenant's count, saying
    /// nothing.
    ///
    /// Over segments this build served, whose record says so, and over the
    /// segments of a move a stop cut short, whose record says the trail was
    /// not yet this build's, the candidate's table holding none of what they
    /// hold.
    #[test]
    fn a_whole_table_beside_segments_that_hold_what_it_does_not_refuses_the_start_by_name() {
        let cipher = table_cipher();
        let rng = SystemKeyRng::new();
        for served in [true, false] {
            let dir = table_dir(if served { "whole-over-segments" } else { "whole-over-a-move" });
            if served {
                drop(a_table_in_segments(&dir, cipher.as_ref()));
            } else {
                let mut moving = Subjects::new();
                for i in 0..12_000 {
                    moving.pseudonym(Realm(1), IDP, &tenant_one(i), &rng).expect("a subject");
                }
                a_move(&dir).write_subjects(&mut moving, cipher.as_ref()).expect("the move's segments");
            }
            let mut candidates = Subjects::new();
            candidates.pseudonym(Realm(1), IDP, "after-the-candidate", &rng).expect("a subject");
            write_whole(&dir, cipher.as_ref(), &candidates);
            let segments = |dir: &Path| -> Vec<Vec<u8>> {
                [1, 2].iter().map(|n| std::fs::read(segment_of(dir, *n)).expect("a segment")).collect()
            };
            let before = segments(&dir);
            let refused = TableFiles::open(&dir, cipher.as_ref()).map(|_| ());
            let kept = dir.join(WHOLE_TABLE_FILE).exists() && segment_numbers(&dir) == [1, 2] && segments(&dir) == before;
            let _ = std::fs::remove_dir_all(&dir);
            let shape = if served { "over segments this build served" } else { "over a move cut short" };
            match refused {
                Err(why) => assert!(
                    why.contains(WHOLE_TABLE_FILE) && why.contains(SEGMENTS_DIR),
                    "{shape}: refused, but not naming the table and its segments: {why}"
                ),
                Ok(()) => panic!("{shape}: a start moved a whole table over segments that held what it did not"),
            }
            assert!(kept, "{shape}: a refused start changed the table or its segments");
        }
    }

    /// An append of a pass's frame that fails part way is cut back to where
    /// the segment was, and the next pass goes on in that segment, which a
    /// start reads whole. The next pass began a segment of its own after it,
    /// so a cut back that did not reach the disk before a power loss left a
    /// torn frame in a segment that was no longer the newest, which a start
    /// refuses.
    #[test]
    fn an_append_that_fails_part_way_is_cut_back_and_the_next_pass_goes_on_in_its_segment() {
        let dir = table_dir("append-failed");
        let cipher = table_cipher();
        let (mut t, mut files) = a_table_in_segments(&dir, cipher.as_ref());
        let newest = segment_of(&dir, 2);
        let was = file_len(&newest);
        let rng = SystemKeyRng::new();
        t.pseudonym(Realm(1), IDP, "fifth", &rng).expect("a subject");
        files.fault = Some(SegmentFault::Torn);
        let failed = files.write_subjects(&mut t, cipher.as_ref()).map(|_| ());
        let cut_back = file_len(&newest);
        let written = files.write_subjects(&mut t, cipher.as_ref()).map(|_| ());
        let numbers = segment_numbers(&dir);
        drop(files);
        let opened = TableFiles::open(&dir, cipher.as_ref()).map(|(t, _)| holds_the_table(&t, true) && t.acts_under(Realm(1), IDP, "fifth"));
        let _ = std::fs::remove_dir_all(&dir);
        assert!(failed.is_err(), "the fixture: the append the disk refused was not refused");
        assert_eq!(cut_back, was, "an append that failed part way was not cut back");
        written.expect("the next pass is written");
        assert_eq!(numbers, [1, 2], "the next pass began a segment of its own past the one it cut back");
        assert_eq!(opened, Ok(true), "the next start does not read back what the passes wrote");
    }

    /// An append that fails part way, and cannot be undone, leaves the
    /// segment the newest, so a start cuts off what it left: a new segment
    /// keeps its number, its first frame written over what the failure left
    /// at the next pass, and one that held frames is written again whole
    /// before anything more is appended to it, as a segment of its own, and
    /// goes (L-1738). A new segment's number went to the next, so the next
    /// pass began another, and the start refused the torn one, saying this
    /// server did not leave it so.
    #[test]
    fn an_append_that_fails_part_way_and_cannot_be_undone_leaves_its_segment_the_newest() {
        let cipher = table_cipher();
        let rng = SystemKeyRng::new();
        // A new segment, the trail's first, past the record its start wrote.
        let dir = table_dir("first-append-stuck");
        let (mut t, mut files) = TableFiles::open(&dir, cipher.as_ref()).expect("a start over no table");
        t.pseudonym(Realm(1), IDP, "only", &rng).expect("a subject");
        files.fault = Some(SegmentFault::Stuck);
        let failed = files.write_subjects(&mut t, cipher.as_ref()).map(|_| ());
        let read_torn = read_subject_table(&dir, cipher.as_ref()).map(|t| t.acts_under(Realm(1), IDP, "only"));
        let written = files.write_subjects(&mut t, cipher.as_ref()).map(|_| ());
        let numbers = segment_numbers(&dir);
        drop(files);
        let opened = TableFiles::open(&dir, cipher.as_ref()).map(|(t, _)| t.acts_under(Realm(1), IDP, "only"));
        let _ = std::fs::remove_dir_all(&dir);
        assert!(failed.is_err(), "the fixture: the append the disk refused was not refused");
        assert_eq!(read_torn, Ok(false), "a new segment's torn first frame is not passed over as the newest's end");
        written.expect("the next pass is written");
        assert_eq!(numbers, [1], "the next pass began a segment past the new one it could not undo");
        assert_eq!(opened, Ok(true), "the next start does not read back the new segment");

        // A segment that held frames.
        let dir = table_dir("append-stuck");
        let (mut t, mut files) = a_table_in_segments(&dir, cipher.as_ref());
        t.pseudonym(Realm(1), IDP, "fifth", &rng).expect("a subject");
        files.fault = Some(SegmentFault::Stuck);
        let failed = files.write_subjects(&mut t, cipher.as_ref()).map(|_| ());
        let read_torn = read_subject_table(&dir, cipher.as_ref()).map(|t| holds_the_table(&t, true) && !t.acts_under(Realm(1), IDP, "fifth"));
        let written = files.write_subjects(&mut t, cipher.as_ref()).map(|_| ());
        let numbers = segment_numbers(&dir);
        drop(files);
        let opened = TableFiles::open(&dir, cipher.as_ref()).map(|(t, _)| holds_the_table(&t, true) && t.acts_under(Realm(1), IDP, "fifth"));
        let _ = std::fs::remove_dir_all(&dir);
        assert!(failed.is_err(), "the fixture: the append the disk refused was not refused");
        assert_eq!(read_torn, Ok(true), "a torn frame the newest segment ends in is not passed over");
        written.expect("the next pass is written");
        // Written again whole, as a segment of its own, and gone: no torn
        // frame is left in a segment past which another was begun.
        assert!(
            numbers.first() == Some(&1) && !numbers.contains(&2),
            "the segment the append could not undo was not written again and removed: segments {numbers:?}"
        );
        assert_eq!(opened, Ok(true), "the next start does not read back what the passes wrote");
    }

    /// While an erasure is held from the files (L-1821), a segment an append
    /// left torn and could not undo takes nothing more, and no segment is
    /// begun past it: what was minted waits for the write that puts the
    /// torn segment down again whole, which a held erasure puts off.
    /// Appended after the part written, a frame would be read as damage,
    /// and in a segment begun past it the part written would be: either
    /// refuses the start by name.
    #[test]
    fn a_segment_an_append_left_torn_takes_nothing_while_an_erasure_is_held() {
        let cipher = table_cipher();
        let rng = SystemKeyRng::new();
        let dir = table_dir("held-append-stuck");
        let (mut t, mut files) = a_table_in_segments(&dir, cipher.as_ref());
        t.pseudonym(Realm(1), IDP, "fifth", &rng).expect("a subject");
        files.fault = Some(SegmentFault::Stuck);
        let failed = files.write_subjects(&mut t, cipher.as_ref()).map(|_| ());
        // An erasure held from the files, and a subject minted beside it.
        t.erase(Realm(2), IDP, "second", &rng).expect("the erasure").expect("the subject");
        t.pseudonym(Realm(1), IDP, "sixth", &rng).expect("a subject");
        let held = files.write_minted(&mut t, cipher.as_ref());
        let numbers_held = segment_numbers(&dir);
        let read_held = read_subject_table(&dir, cipher.as_ref()).map(|t| {
            holds_the_table(&t, true) && !t.acts_under(Realm(1), IDP, "fifth") && !t.acts_under(Realm(1), IDP, "sixth")
        });
        // The erasure's records durable: the next write takes everything.
        let written = files.write_subjects(&mut t, cipher.as_ref()).map(|_| ());
        drop(files);
        let opened = TableFiles::open(&dir, cipher.as_ref()).map(|(t, _)| {
            !t.acts_under(Realm(2), IDP, "second")
                && t.acts_under(Realm(3), IDP, "third")
                && t.acts_under(Realm(1), IDP, "fifth")
                && t.acts_under(Realm(1), IDP, "sixth")
                && (0..12_000).all(|i| t.acts_under(Realm(1), IDP, &tenant_one(i)))
        });
        let _ = std::fs::remove_dir_all(&dir);
        assert!(failed.is_err(), "the fixture: the append the disk refused was not refused");
        assert_eq!(held, Ok(0), "a write while an erasure was held appended to, or past, a segment an append left torn");
        assert_eq!(numbers_held, [1, 2], "a write while an erasure was held began a segment past the torn one");
        assert_eq!(
            read_held,
            Ok(true),
            "while an erasure was held, the table on disk did not read as it was before it, its torn end passed over"
        );
        written.expect("the write once the erasure's records are durable");
        assert_eq!(opened, Ok(true), "the next start does not read back what the writes left");
    }

    /// A write of a file again whose rename fails leaves no copy of the file
    /// as it was to be (`.tmp`) beside it. For a segment of the subject
    /// table the copy holds identities a later erasure removes, and once the
    /// segment has gone nothing writes that name again, so a sealed copy of
    /// identities erased since stayed in the trail's directory.
    #[test]
    fn a_write_whose_rename_fails_leaves_no_copy_beside_the_file() {
        let dir = table_dir("rename-failed");
        // The file's place is a directory, which a rename does not replace.
        let target = dir.join("00000003.seg");
        std::fs::create_dir_all(target.join("in-the-way")).expect("a directory in the file's place");
        let refused = write_atomic(&target, b"a segment");
        let left = target.with_extension("tmp").exists();
        let _ = std::fs::remove_dir_all(&dir);
        assert!(refused.is_err(), "the fixture: a rename onto a directory succeeded");
        assert!(!left, "a write whose rename failed left its copy beside the file");
    }

    /// A segment of the subject table removed once it holds nothing takes
    /// with it the copy a write of it again cut short left beside it, which
    /// holds identities erased since. Segment 2 holds realm 1's identities
    /// alone, and every one of them is erased.
    #[test]
    fn a_segment_removed_takes_the_copy_a_write_of_it_cut_short_left_beside_it() {
        let dir = table_dir("removed-copy");
        let cipher = table_cipher();
        let rng = SystemKeyRng::new();
        let mut t = Subjects::new();
        let mut files = TableFiles::new(&dir);
        for i in 0..12_000 {
            t.pseudonym(Realm(1), IDP, &tenant_one(i), &rng).expect("a subject");
        }
        files.write_subjects(&mut t, cipher.as_ref()).expect("the pass is written");
        assert_eq!(segment_numbers(&dir), [1, 2], "the fixture: the table is not in two segments");
        let copy = segment_of(&dir, 2).with_extension("tmp");
        std::fs::write(&copy, b"a write of segment 2 again, cut short").expect("a copy beside segment 2");
        for i in 0..12_000 {
            t.erase(Realm(1), IDP, &tenant_one(i), &rng).expect("the erasure").expect("the subject");
        }
        files.write_subjects(&mut t, cipher.as_ref()).expect("the erasures are written");
        let gone = !segment_of(&dir, 2).exists();
        let left = copy.exists();
        let _ = std::fs::remove_dir_all(&dir);
        assert!(gone, "the fixture: segment 2 was not removed once it held nothing");
        assert!(!left, "segment 2 was removed, and the copy a write of it cut short left beside it was kept");
    }

    /// A start removes the copies writes of segments cut short left beside
    /// them (`.tmp`), which may hold identities erased since, and serves.
    #[test]
    fn a_start_removes_the_copies_writes_cut_short_left_beside_the_segments() {
        let dir = table_dir("stray-copies");
        let cipher = table_cipher();
        drop(a_table_in_segments(&dir, cipher.as_ref()));
        let strays = [dir.join(SEGMENTS_DIR).join("00000002.tmp"), dir.join(SEGMENTS_DIR).join("00000009.tmp")];
        for s in &strays {
            std::fs::write(s, b"a write cut short").expect("a stray copy");
        }
        let opened = TableFiles::open(&dir, cipher.as_ref()).map(|(t, _)| holds_the_table(&t, true));
        let left: Vec<&PathBuf> = strays.iter().filter(|s| s.exists()).collect();
        let _ = std::fs::remove_dir_all(&dir);
        assert_eq!(opened, Ok(true), "a start over copies left beside the segments did not serve the table");
        assert!(left.is_empty(), "a start left copies beside the segments: {left:?}");
    }

    // ─── The subject table at scale: a realm's parties a file, small segments written together, and no copy put back (L-1737, L-1738, L-1741) ──

    /// A trail's health for a test that drives its table's files itself
    /// ([`TableFiles::save`]), counting their writes.
    fn table_health() -> Health {
        const QUEUE: usize = FLOODED_QUEUE;
        Health {
            refusing: Arc::new(AtomicBool::new(false)),
            paused: Arc::new(std::sync::Mutex::new(())),
            queue: QUEUE,
            shares: Arc::new(Shares::new(QUEUE)),
            lazy_room: Arc::new(LazyRoom::new(QUEUE)),
            repeats: Arc::new(RepeatCounts::new()),
            log_refused: Arc::default(),
            answered: Arc::default(),
            sync_delay: Arc::default(),
            losses: Arc::new(std::sync::Mutex::new(Losses {
                durable: 0,
                dropped: 0,
                since: 0,
                after_stop: 0,
            })),
            fail_open: false,
            rotate_every_ms: crate::config::DEFAULT_ROTATION_INTERVAL_SECS * 1000,
            unsent_max_mb: None,
            fail_sync: Arc::default(),
            fail_beacon: Arc::default(),
            cut_syncs_short: Arc::default(),
            fail_made_for: Arc::default(),
            table_writes: Arc::default(),
            table_bytes: Arc::default(),
            table_most: Arc::default(),
            batches: Arc::default(),
        }
    }

    /// The segments of `dir`'s subject table on disk, whatever their kind,
    /// and the bytes they hold together: what a start reads.
    fn segments_on_disk(dir: &Path) -> (usize, u64) {
        let mut out = (0, 0);
        for e in std::fs::read_dir(dir.join(SEGMENTS_DIR)).expect("the segments' directory") {
            let path = e.expect("an entry").path();
            if path.is_file() && path.extension().is_none_or(|x| x != "tmp") {
                out.0 += 1;
                out.1 += file_len(&path);
            }
        }
        out
    }

    /// Each of `realms`' parties in `table` put in the trail's directory
    /// `dir` as the trail writes them ([`TableFiles::write_parties`]), at
    /// generation none, without the syncs its writes make: a fixture of many
    /// realms' parties, written as fast as the disk takes them.
    fn put_party_files(dir: &Path, cipher: &dyn AuditCipher, table: &Subjects, realms: impl Iterator<Item = Realm>) {
        let files = TableFiles::new(dir);
        std::fs::create_dir_all(dir.join(PARTY_DIR)).expect("the parties' directory");
        for realm in realms {
            if let Some(plain) = table.encode_party_file(realm) {
                let sealed = cipher.seal(&plain, &party_binding(realm, 0)).expect("seal the parties");
                std::fs::write(files.party_path(realm), [&0u32.to_be_bytes()[..], &sealed[..]].concat())
                    .expect("write the parties");
            }
        }
    }

    /// Every file of `dir`'s trail that holds the subject table's parties,
    /// whatever their layout, with what each holds.
    fn party_files(dir: &Path) -> Vec<(PathBuf, Vec<u8>)> {
        let mut out = Vec::new();
        let mut look = vec![dir.to_path_buf()];
        while let Some(d) = look.pop() {
            for e in std::fs::read_dir(&d).expect("a directory") {
                let path = e.expect("an entry").path();
                let named = path.strip_prefix(dir).expect("under the trail").to_string_lossy().contains("parties");
                if path.is_dir() {
                    look.push(path);
                } else if named && path.extension().is_none_or(|x| x != "tmp") {
                    let bytes = std::fs::read(&path).expect("a party file");
                    out.push((path, bytes));
                }
            }
        }
        out
    }

    /// A pass that names one tenant's new party writes that tenant's parties
    /// and no other's, and no pass writes more than its bound of them, at
    /// 10,000 tenants (L-1737; the owner's item 48). The parties were sealed
    /// and written whole — the server's own and every tenant's together —
    /// at most every five seconds, and at every erasure of one, on the one
    /// thread every tenant's records wait on: a tenant's realm holds up to
    /// 1,088 of them, so 10,000 tenants could hold some 11 million, about
    /// 1.1 GB, every byte written again for one tenant's failed login.
    /// Asserted on the bytes the writes carried, which no host's speed
    /// changes.
    #[test]
    fn a_pass_that_names_one_tenants_new_party_writes_that_tenants_parties_alone() {
        const TENANTS: u32 = 10_000;
        const EACH: u32 = 8;
        let dir = table_dir("party-writes");
        let cipher = table_cipher();
        let rng = SystemKeyRng::new();
        let mut table = Subjects::new();
        for r in 1..=TENANTS {
            for i in 0..EACH {
                table.source_pseudonym(Realm(r), &format!("203.0.113.{i}"), Held::ByLogin, &rng).expect("a party");
            }
        }
        let whole = table.encode_parties().len();
        // The table as an earlier build left it, whole, and each realm's
        // parties in its file, put there unsynced, beside the record a
        // start's move writes first: a start that moved them there from a
        // file of every realm's, as the failing-first run had it, synced
        // 10,000 files, some 38 s on this host's debug suite.
        write_whole(&dir, cipher.as_ref(), &table);
        put_a_moves_record(&dir, cipher.as_ref());
        put_party_files(&dir, cipher.as_ref(), &table, (1..=TENANTS).map(Realm));
        let (subjects, mut files) = TableFiles::open(&dir, cipher.as_ref()).expect("the table opens");
        let mut log = AuditLog::open(
            &dir.join("audit.wal"),
            Arc::clone(&cipher),
            Arc::new(SystemKeyRng::new()),
            Retention::default(),
            Box::new(MemoryBeacons::default()),
            100,
        )
        .expect("a new chain")
        .with_subjects(subjects);
        let health = table_health();
        // Whatever the start left owed.
        files.save(&mut log, cipher.as_ref(), 0, false, &health);
        let bytes = || health.table_bytes.load(Ordering::SeqCst);
        let before = bytes();
        log.subjects_mut().source_pseudonym(Realm(5_000), "198.51.100.7", Held::ByLogin, &rng).expect("a party");
        files.save(&mut log, cipher.as_ref(), PARTIES_WRITTEN_EVERY_MS, false, &health);
        let minted = bytes() - before;
        // Every tenant names a new party: a pass writes its bound of them.
        for r in 1..=TENANTS {
            log.subjects_mut().source_pseudonym(Realm(r), "198.51.100.8", Held::ByLogin, &rng).expect("a party");
        }
        health.table_most.store(0, Ordering::SeqCst);
        files.most_party_files = 0;
        let before = bytes();
        for pass in 2..5 {
            files.save(&mut log, cipher.as_ref(), pass * PARTIES_WRITTEN_EVERY_MS, false, &health);
        }
        let (most, wrote) = (health.table_most.load(Ordering::SeqCst), bytes() - before);
        let most_files = files.most_party_files;
        drop(log);
        let _ = std::fs::remove_dir_all(&dir);
        eprintln!(
            "[L-1737] {TENANTS} tenants of {EACH} parties each, {whole} bytes of them: a pass that named one tenant's \
             new party wrote {minted} bytes; with every tenant's changed, three passes wrote {wrote}, {most} at most, \
             in {most_files} files at most"
        );
        assert!(minted > 0, "the fixture: a pass that named a new party wrote none");
        assert!(
            minted < 16 << 10,
            "a pass that named one tenant's new party wrote {minted} bytes of the parties, every tenant's together \
             {whole}"
        );
        assert!(wrote > 0, "with every tenant's parties changed, three passes wrote none");
        assert!(
            most as usize <= PARTY_BYTES_A_PASS,
            "with every tenant's parties changed, a pass wrote {most} bytes of them, past its bound of \
             {PARTY_BYTES_A_PASS}"
        );
        assert!(
            (1..=PARTY_FILES_A_PASS).contains(&most_files),
            "with every tenant's parties changed, a pass wrote {most_files} realms' files of them, its bound \
             {PARTY_FILES_A_PASS}"
        );
    }

    /// A party the subject table let go for room leaves its realm's parties'
    /// file on disk only once the record that it was let go is on the disk
    /// (L-1820; remediation plan M31). A sync cut short before the chain's
    /// fsync — a record of what the table let go that could not be sealed,
    /// say — handed the count back to the table, and the next write of the
    /// parties took the party out of its file all the same, in a pass that
    /// erased nothing: a crash then left the records that name it naming a
    /// pseudonym that resolves to no one, and nothing on the record of why,
    /// so it could be taken for an erased one. Realm 7's sources that only
    /// sessions' openings named, one past their bound.
    #[test]
    fn a_party_let_go_leaves_the_parties_on_disk_only_once_the_record_of_it_is_durable() {
        let dir = table_dir("let-go-durable");
        let cipher = table_cipher();
        let rng = SystemKeyRng::new();
        let (subjects, mut files) = TableFiles::open(&dir, cipher.as_ref()).expect("the table opens");
        let mut log = AuditLog::open(
            &dir.join("audit.wal"),
            Arc::clone(&cipher),
            Arc::new(SystemKeyRng::new()),
            Retention::default(),
            Box::new(MemoryBeacons::default()),
            100,
        )
        .expect("a new chain")
        .with_subjects(subjects);
        let health = table_health();
        let source = |i: usize| format!("198.51.100.{i}");
        let mut first = None;
        for i in 0..engram_audit::GROUP_SESSION_SOURCES {
            let p = log.subjects_mut().source_pseudonym(Realm(7), &source(i), Held::BySession, &rng).expect("a source");
            first.get_or_insert(p);
        }
        let first = first.expect("the first source");
        log.sync().expect("the sources' pass is synced");
        files.save(&mut log, cipher.as_ref(), 0, false, &health);
        let on_disk = || read_subject_table(&dir, cipher.as_ref()).expect("the subject table on disk");
        // Whether a record that realm 7 let a source go is on the disk.
        let let_go_durable = |log: &AuditLog| {
            log.entries_from(0).iter().filter(|e| e.seq < log.durable_len()).any(|e| {
                open_entry(cipher.as_ref(), e)
                    .is_ok_and(|r| r.realm == Realm(7) && matches!(r.event, AuditEvent::PartiesLetGo { sessions: 1, .. }))
            })
        };
        let before = on_disk().resolve(first).is_some();
        // One more, and the first is let go for room; the pass's sync is cut
        // short before the chain's fsync, and the parties are due.
        log.subjects_mut().source_pseudonym(Realm(7), &source(255), Held::BySession, &rng).expect("one more source");
        health.cut_syncs_short.store(true, Ordering::SeqCst);
        let cut = cut_short(&health).and_then(|()| log.sync());
        files.save(&mut log, cipher.as_ref(), PARTIES_WRITTEN_EVERY_MS, false, &health);
        // What a crash now would find.
        let held = (on_disk().resolve(first).is_some(), let_go_durable(&log));
        // The syncs go through again: the next pass's write of the parties.
        health.cut_syncs_short.store(false, Ordering::SeqCst);
        files.save(&mut log, cipher.as_ref(), 2 * PARTIES_WRITTEN_EVERY_MS, false, &health);
        let written = (on_disk().resolve(first).is_some(), let_go_durable(&log));
        drop(log);
        let _ = std::fs::remove_dir_all(&dir);
        assert!(before, "the fixture: the first source never reached the parties on disk");
        assert!(cut.is_err(), "the fixture: a sync cut short succeeded");
        assert_eq!(
            held,
            (true, false),
            "while no record that the first source was let go was on the disk, the parties on disk took it out: (it \
             resolves on disk, its letting go is on the disk)"
        );
        assert_eq!(
            written,
            (false, true),
            "once a sync could reach the disk, the parties on disk kept the source let go, or no record of its letting \
             go reached the disk: (it resolves on disk, its letting go is on the disk)"
        );
    }

    /// Erasures that leave segments small have them written together, so
    /// the segments a start reads stay about as many as what they hold fills
    /// (L-1738; the owner's item 48). An erasure wrote what the segment that
    /// held what it erased still held again, at its own number, however
    /// little that was: the segments only ever grew in number, every one
    /// read as the trail starts — at 100 million identities some 11,000 —
    /// however many were erased. Realm 1's 40,000 identities, in five
    /// segments, nine in ten of them erased, a thousand a pass.
    #[test]
    fn erasures_that_leave_segments_small_have_them_written_together() {
        let dir = table_dir("small-segments");
        let cipher = table_cipher();
        let rng = SystemKeyRng::new();
        let mut t = Subjects::new();
        let mut files = TableFiles::new(&dir);
        for i in 0..40_000 {
            t.pseudonym(Realm(1), IDP, &tenant_one(i), &rng).expect("a subject");
        }
        files.write_subjects(&mut t, cipher.as_ref()).expect("the pass is written");
        let (before, _) = segments_on_disk(&dir);
        for i in (0..40_000).filter(|i| i % 10 != 0) {
            t.erase(Realm(1), IDP, &tenant_one(i), &rng).expect("the erasure").expect("the subject");
            if i % 1_000 == 999 {
                files.write_subjects(&mut t, cipher.as_ref()).expect("a pass of erasures is written");
            }
        }
        files.write_subjects(&mut t, cipher.as_ref()).expect("the last erasures are written");
        drop(files);
        let (segments, held) = segments_on_disk(&dir);
        let opened = TableFiles::open(&dir, cipher.as_ref())
            .map(|(t, _)| (0..40_000).all(|i| t.acts_under(Realm(1), IDP, &tenant_one(i)) == i.is_multiple_of(10)));
        let _ = std::fs::remove_dir_all(&dir);
        let fills = held.div_ceil(SEGMENT_BYTES / 2) + 1;
        eprintln!("[L-1738] 40,000 identities in {before} segments; 36,000 erased: {segments} segments of {held} bytes");
        assert!(before >= 4, "the fixture: 40,000 identities in {before} segments");
        assert_eq!(opened, Ok(true), "the table read back is not what the erasures left");
        assert!(
            segments as u64 <= fills,
            "erasures left {segments} segments holding {held} bytes, which {fills} hold at half a segment each"
        );
    }

    /// A segment's number is never taken again once its segment has gone
    /// (L-1741). An erasure that emptied the newest segment removed it, and
    /// the next start numbered the next segment from the newest left: so a
    /// sealed copy of the segment that went, from a backup, opened as the
    /// new one, frame by frame. Realm 1's 12,000 identities fill segment 1
    /// and begin segment 2, every one is erased, and as many again are named
    /// after a restart.
    #[test]
    fn a_segments_number_is_never_taken_again_once_its_segment_has_gone() {
        let dir = table_dir("numbers");
        let cipher = table_cipher();
        let rng = SystemKeyRng::new();
        let mut t = Subjects::new();
        let mut files = TableFiles::new(&dir);
        for i in 0..12_000 {
            t.pseudonym(Realm(1), IDP, &tenant_one(i), &rng).expect("a subject");
        }
        files.write_subjects(&mut t, cipher.as_ref()).expect("the pass is written");
        let first: BTreeSet<u32> = segment_numbers(&dir).into_iter().collect();
        for i in 0..12_000 {
            t.erase(Realm(1), IDP, &tenant_one(i), &rng).expect("the erasure").expect("the subject");
        }
        files.write_subjects(&mut t, cipher.as_ref()).expect("the erasures are written");
        let left: BTreeSet<u32> = segment_numbers(&dir).into_iter().collect();
        drop(files);
        let (mut t, mut files) = TableFiles::open(&dir, cipher.as_ref()).expect("a start");
        for i in 0..12_000 {
            t.pseudonym(Realm(1), IDP, &format!("again-{i:05}@tenant-1.example"), &rng).expect("a subject");
        }
        files.write_subjects(&mut t, cipher.as_ref()).expect("the pass is written");
        let after: BTreeSet<u32> = segment_numbers(&dir).into_iter().collect();
        drop(files);
        let _ = std::fs::remove_dir_all(&dir);
        let gone: BTreeSet<u32> = first.difference(&left).copied().collect();
        let again: Vec<u32> = after.intersection(&gone).copied().collect();
        assert_eq!(first.len(), 2, "the fixture: segments {first:?}");
        assert!(!gone.is_empty(), "the fixture: no segment went once its identities were erased ({left:?})");
        assert!(again.is_empty(), "segment numbers {again:?} were taken again once their segments had gone");
    }

    /// An older copy of a segment put back — from a backup, or by someone
    /// who can write the disk — refuses the start, naming it, and is left
    /// as it was (L-1741): the table's record of its segments says which
    /// are its own. A segment written again was written over at its own
    /// number, so its older copy, sealed to the same number, opened as it,
    /// and every identity erased since resolved again. Realm 1's identities
    /// are erased, and segment 1's copy from before is put back: once at
    /// once, and once after what holds segment 1's keys now was written
    /// again in turn.
    #[test]
    fn an_older_copy_of_a_segment_put_back_refuses_the_start_by_name() {
        let cipher = table_cipher();
        let rng = SystemKeyRng::new();
        let mut outcomes = Vec::new();
        for later in [false, true] {
            let dir = table_dir(if later { "put-back-later" } else { "put-back" });
            let (mut t, mut files) = a_table_in_segments(&dir, cipher.as_ref());
            let copy = std::fs::read(segment_of(&dir, 1)).expect("segment 1");
            for i in 0..12_000 {
                t.erase(Realm(1), IDP, &tenant_one(i), &rng).expect("the erasure").expect("the subject");
            }
            files.write_subjects(&mut t, cipher.as_ref()).expect("the erasures are written");
            if later {
                t.erase(Realm(2), IDP, "second", &rng).expect("the erasure").expect("the subject");
                files.write_subjects(&mut t, cipher.as_ref()).expect("the erasure is written");
            }
            drop(files);
            let put_back = segment_of(&dir, 1);
            std::fs::write(&put_back, &copy).expect("put the older copy back");
            let opened = TableFiles::open(&dir, cipher.as_ref())
                .map(|(t, _)| (0..12_000).filter(|i| t.acts_under(Realm(1), IDP, &tenant_one(*i))).count());
            let kept = std::fs::read(&put_back).is_ok_and(|b| b == copy);
            let _ = std::fs::remove_dir_all(&dir);
            outcomes.push((later, opened, kept, put_back.display().to_string()));
        }
        for (later, opened, kept, named) in outcomes {
            let shape = if later { "after what took its place was written again" } else { "at once" };
            match opened {
                Err(why) => assert!(why.contains(&named), "{shape}: refused, but not naming the copy put back: {why}"),
                Ok(back) => panic!(
                    "{shape}: a start over an older copy of segment 1 put back served, {back} identities erased since \
                     resolving again"
                ),
            }
            assert!(kept, "{shape}: a refused start changed the copy put back");
        }
    }

    /// A new segment whose first frame an append left part written, and
    /// could not undo, is removed before a segment written whole takes its
    /// number (L-1741): the number stays the next segment's, so an erasure
    /// in the pass after wrote a segment of that number beside it, and the
    /// next start refused the two of one number. Segment 2 is filled and
    /// segment 3 begun in one pass whose append of segment 3's first frame
    /// the disk refuses and will not undo; the next pass erases realm 1.
    #[test]
    fn a_new_segment_an_append_left_torn_is_removed_before_its_number_is_taken() {
        let dir = table_dir("torn-new-number");
        let cipher = table_cipher();
        let rng = SystemKeyRng::new();
        let (mut t, mut files) = a_table_in_segments(&dir, cipher.as_ref());
        let fill = |i: usize| format!("fill-{i:05}@tenant-4.example");
        for i in 0..9_000 {
            t.pseudonym(Realm(4), IDP, &fill(i), &rng).expect("a subject");
        }
        files.fault = Some(SegmentFault::StuckNew);
        let failed = files.write_subjects(&mut t, cipher.as_ref()).map(|_| ());
        for i in 0..12_000 {
            t.erase(Realm(1), IDP, &tenant_one(i), &rng).expect("the erasure").expect("the subject");
        }
        let written = files.write_subjects(&mut t, cipher.as_ref()).map(|_| ());
        drop(files);
        let opened = TableFiles::open(&dir, cipher.as_ref()).map(|(t, _)| {
            t.acts_under(Realm(2), IDP, "second")
                && (0..12_000).all(|i| !t.acts_under(Realm(1), IDP, &tenant_one(i)))
                && (0..9_000).all(|i| t.acts_under(Realm(4), IDP, &fill(i)))
        });
        let _ = std::fs::remove_dir_all(&dir);
        assert!(failed.is_err(), "the fixture: the append the disk refused was not refused");
        written.expect("the pass after is written");
        assert_eq!(opened, Ok(true), "the next start does not read back what the passes wrote");
    }

    /// A new segment a crash left empty — its file made, its first frame not
    /// on the disk — goes at the next start, and is not read as a copy put
    /// back by a start after that (L-1741). Kept, it held nothing the table
    /// lists, and once a later number was taken a start refused it as an
    /// older copy below the next number.
    #[test]
    fn a_new_segment_a_crash_left_empty_goes_and_is_never_taken_for_a_copy_put_back() {
        let dir = table_dir("empty-new");
        let cipher = table_cipher();
        let rng = SystemKeyRng::new();
        drop(a_table_in_segments(&dir, cipher.as_ref()));
        std::fs::write(segment_of(&dir, 3), b"").expect("a new segment's file, empty");
        let (mut t, mut files) = TableFiles::open(&dir, cipher.as_ref()).expect("a start over an empty new segment");
        t.erase(Realm(3), IDP, "third", &rng).expect("the erasure").expect("the subject");
        files.write_subjects(&mut t, cipher.as_ref()).expect("the erasure is written");
        drop(files);
        let opened = TableFiles::open(&dir, cipher.as_ref()).map(|(t, _)| holds_the_table(&t, false));
        let left = segment_of(&dir, 3).exists();
        let _ = std::fs::remove_dir_all(&dir);
        assert_eq!(opened, Ok(true), "a start after one over an empty new segment does not serve the table");
        assert!(!left, "the empty new segment was kept");
    }

    /// An older copy of a realm's parties put back after an erasure changed
    /// them refuses the start, naming it (L-1741): the parties were written
    /// over in place, so a copy from before the erasure opened as they are
    /// now, and the erased party resolved again.
    #[test]
    fn an_older_copy_of_a_realms_parties_put_back_after_an_erasure_refuses_the_start_by_name() {
        let dir = table_dir("parties-put-back");
        let cipher = table_cipher();
        let rng = SystemKeyRng::new();
        let mut table = Subjects::new();
        for r in 1..=3 {
            table.pseudonym(Realm(r), IDP, "someone", &rng).expect("a subject");
            for source in ["198.51.100.7", "198.51.100.9"] {
                table.source_pseudonym(Realm(r), source, Held::ByLogin, &rng).expect("a party");
            }
        }
        let (trail, _, _) = over_a_table(&dir, &table, Arc::clone(&cipher));
        let wait = Duration::from_secs(60);
        // A pass, which settles whatever the start left owed.
        trail.durable(Realm(2), None, Some(1), AuditEvent::privileged("TRACE"), wait).expect("a record");
        let copies = party_files(&dir);
        trail
            .erase_subject(engram_audit::SOURCE_ISSUER, "198.51.100.7", wait)
            .expect("the erasure is confirmed");
        assert!(trail.stop(wait), "the trail did not stop");
        for (path, bytes) in &copies {
            std::fs::write(path, bytes).expect("put the older copy back");
        }
        let named: Vec<String> = copies.iter().map(|(p, _)| p.display().to_string()).collect();
        let opened = TableFiles::open(&dir, cipher.as_ref()).map(|(t, _)| t.names(Realm(2), engram_audit::SOURCE_ISSUER, "198.51.100.7"));
        let _ = std::fs::remove_dir_all(&dir);
        assert!(!copies.is_empty(), "the fixture: no parties on disk before the erasure");
        match opened {
            Err(why) => assert!(named.iter().any(|n| why.contains(n)), "refused, but naming none of the copies put back: {why}"),
            Ok(resolves) => panic!(
                "a start over an older copy of the parties put back after an erasure served, the erased source {}",
                if resolves { "resolving again" } else { "not resolving" }
            ),
        }
    }

    /// The table's segments or a realm's parties with no record of the
    /// table's files beside them refuse the start, naming the record
    /// (L-1741): every start writes that record before any such file, so
    /// one that is gone was removed. Read without it, every check the
    /// record makes was off — no segment was below the next number, no
    /// realm's parties of a generation older than it names — so a realm's
    /// parties from before an erasure, put back with the record removed,
    /// opened, and the erased source resolved again. A realm's parties so,
    /// and the segments of a table alone.
    #[test]
    fn table_files_whose_record_was_removed_refuse_the_start_naming_it() {
        let cipher = table_cipher();
        let rng = SystemKeyRng::new();
        let mut outcomes = Vec::new();
        // A realm's parties from before an erasure of a source, put back.
        let dir = table_dir("record-removed-parties");
        let mut table = Subjects::new();
        for r in 1..=3 {
            table.pseudonym(Realm(r), IDP, "someone", &rng).expect("a subject");
            for source in ["198.51.100.7", "198.51.100.9"] {
                table.source_pseudonym(Realm(r), source, Held::ByLogin, &rng).expect("a party");
            }
        }
        let (trail, _, _) = over_a_table(&dir, &table, Arc::clone(&cipher));
        let wait = Duration::from_secs(60);
        trail.durable(Realm(2), None, Some(1), AuditEvent::privileged("TRACE"), wait).expect("a record");
        let copies = party_files(&dir);
        trail
            .erase_subject(engram_audit::SOURCE_ISSUER, "198.51.100.7", wait)
            .expect("the erasure is confirmed");
        assert!(trail.stop(wait), "the trail did not stop");
        let _ = std::fs::remove_file(dir.join(INDEX_FILE));
        for (path, bytes) in &copies {
            std::fs::write(path, bytes).expect("put the older copy back");
        }
        let opened = TableFiles::open(&dir, cipher.as_ref())
            .map(|(t, _)| t.names(Realm(2), engram_audit::SOURCE_ISSUER, "198.51.100.7"));
        let kept = copies.iter().all(|(p, b)| std::fs::read(p).is_ok_and(|now| now == *b));
        outcomes.push(("a realm's parties from before an erasure", opened.map(|r| (r, 0)), kept, dir.clone()));
        // A table in segments alone.
        let dir = table_dir("record-removed-segments");
        drop(a_table_in_segments(&dir, cipher.as_ref()));
        let _ = std::fs::remove_file(dir.join(INDEX_FILE));
        let before = segment_numbers(&dir);
        let opened = TableFiles::open(&dir, cipher.as_ref()).map(|(t, _)| (holds_the_table(&t, true), t.len()));
        let kept = segment_numbers(&dir) == before;
        outcomes.push(("segments", opened, kept, dir.clone()));
        for (shape, opened, kept, dir) in outcomes {
            let record = dir.join(INDEX_FILE).display().to_string();
            let _ = std::fs::remove_dir_all(&dir);
            match opened {
                Err(why) => assert!(why.contains(&record), "{shape}: refused, but not naming the record {record}: {why}"),
                Ok((resolves, held)) => panic!(
                    "{shape}, with no record of the table's files beside them: the start served ({held} identities), {}",
                    if resolves { "what they held resolving" } else { "what they held not resolving" }
                ),
            }
            assert!(kept, "{shape}: a refused start changed the files");
        }
    }

    /// A segment's number is not taken again when a crash follows its
    /// removal (L-1741): an erasure that empties the newest segment, which
    /// holds no realm's key, writes nothing in its place and removes it,
    /// and a crash then leaves no segment of a number past it. Only the
    /// record of the table's files names that number, and it was written
    /// only as segments were written whole or went, after their files went:
    /// so the next start took the number from the files, and the next
    /// segment begun took it again, a sealed copy of the one that went
    /// opening as it. Realm 1's identities fill segment 2 and begin segment
    /// 3; those segment 3 holds are erased in a pass the crash ends, and a
    /// pass after the restart names more.
    #[test]
    fn a_segments_number_is_not_taken_again_when_a_crash_follows_its_removal() {
        let dir = table_dir("number-after-crash");
        let cipher = table_cipher();
        let rng = SystemKeyRng::new();
        let (mut t, mut files) = a_table_in_segments(&dir, cipher.as_ref());
        // Segment 2 filled, a pass at a time, so that each pass's frame
        // fits it and the next begins segment 3.
        let more = |i: usize| format!("more-{i:05}@tenant-1.example");
        let mut minted = 0;
        loop {
            let len = file_len(&segment_of(&dir, 2));
            if len + SEGMENT_ROOM > SEGMENT_BYTES {
                break;
            }
            let fits = ((SEGMENT_BYTES - SEGMENT_ROOM - len) / 160).max(1) as usize;
            for _ in 0..fits {
                t.pseudonym(Realm(1), IDP, &more(minted), &rng).expect("a subject");
                minted += 1;
            }
            files.write_subjects(&mut t, cipher.as_ref()).expect("a pass is written");
        }
        assert_eq!(segment_numbers(&dir), [1, 2], "the fixture: segment 2 was not filled alone");
        let lone = |i: usize| format!("lone-{i:02}@tenant-1.example");
        for i in 0..10 {
            t.pseudonym(Realm(1), IDP, &lone(i), &rng).expect("a subject");
        }
        files.write_subjects(&mut t, cipher.as_ref()).expect("the pass that begins segment 3");
        assert_eq!(segment_numbers(&dir), [1, 2, 3], "the fixture: segment 3 was not begun alone");
        for i in 0..10 {
            t.erase(Realm(1), IDP, &lone(i), &rng).expect("the erasure").expect("the subject");
        }
        files.fault = Some(SegmentFault::StopAfterRemoval);
        let crashed = files.write_subjects(&mut t, cipher.as_ref());
        let left = segment_numbers(&dir);
        drop(files);
        let (mut t, mut files) = TableFiles::open(&dir, cipher.as_ref()).expect("a start after the crash");
        let again = |i: usize| format!("again-{i:02}@tenant-1.example");
        for i in 0..10 {
            t.pseudonym(Realm(1), IDP, &again(i), &rng).expect("a subject");
        }
        files.write_subjects(&mut t, cipher.as_ref()).expect("the pass after the restart");
        let after = segment_numbers(&dir);
        drop(files);
        let _ = std::fs::remove_dir_all(&dir);
        assert!(crashed.is_err(), "the fixture: the pass the crash ends was not cut short");
        assert_eq!(left, [1, 2], "the fixture: the erasure did not remove segment 3 alone");
        assert!(!after.contains(&3), "segment number 3 was taken again after its segment went: {after:?}");
        assert_eq!(after.len(), 3, "the pass after the restart began no segment of its own: {after:?}");
    }

    /// A pass writes no realm's parties' file that would take what it writes
    /// past its bound of bytes (L-1737). The bound was looked at before each
    /// file, so a pass went past it by a file: by up to some 110 KB for a
    /// tenant's realm, 1.6 MB for the server's. Three realms of eight
    /// parties each, under a bound two of their files fit.
    #[test]
    fn a_pass_writes_no_realms_parties_past_its_bound_of_bytes() {
        let dir = table_dir("party-bytes-bound");
        let cipher = table_cipher();
        let rng = SystemKeyRng::new();
        let mut t = Subjects::new();
        for r in 1..=3 {
            for i in 0..8 {
                t.source_pseudonym(Realm(r), &format!("203.0.113.{i}"), Held::ByLogin, &rng).expect("a party");
            }
        }
        let each = t.encode_party_file(Realm(1)).expect("realm 1's parties").len();
        let bound = 2 * each + each / 2;
        let mut files = TableFiles::new(&dir);
        let first = files.write_parties(&mut t, cipher.as_ref(), true, Some((PARTY_FILES_A_PASS, bound)), &mut || false);
        let second = files.write_parties(&mut t, cipher.as_ref(), true, Some((PARTY_FILES_A_PASS, bound)), &mut || false);
        drop(files);
        let _ = std::fs::remove_dir_all(&dir);
        let (wrote, bytes, all) = first.expect("the first pass");
        eprintln!("[L-1737] three realms' parties of {each} bytes each, a bound of {bound}: the first pass wrote {wrote} files, {bytes} bytes");
        assert!(
            bytes <= bound,
            "a pass wrote {wrote} realms' parties, {bytes} bytes, past its bound of {bound}"
        );
        assert_eq!((wrote, all), (2, false), "a pass under a bound two files fit did not write two and leave one");
        assert_eq!(second.map(|(n, _, all)| (n, all)), Ok((1, true)), "the pass after did not write the one left");
    }

    /// The figures a measurement prints a million times smaller or larger:
    /// `bytes` in MB, or "not read" where the platform keeps none.
    fn megabytes(bytes: Option<usize>) -> String {
        bytes.map_or_else(|| "not read".to_string(), |b| format!("{} MB", b / 1_000_000))
    }

    /// What a start costs over the subject table at the default limit and
    /// 10,000 tenants: 100 million identities, some 11,000 segments and
    /// 11 GB (L-1738; the owner's item 48). The table is held in memory, so
    /// a start reads every segment, and its time and memory grow with what
    /// the table holds. Built as a trail writes it — each tenant's 10,000
    /// identities named in a pass of their own — under a key table in its
    /// directory, then opened in a process of its own, so that the peak it
    /// reports is the start's alone: the seconds `TableFiles::open` took, the
    /// identities it read, the segments and their bytes, the process's peak
    /// memory and its memory after, and each a million identities. A start
    /// reads about the table's bytes and holds about the memory the book
    /// gives, some 45 GB at 100 million; the build before it holds as much,
    /// in the test's own process, and writes 11 GB under `TMPDIR`.
    ///
    /// A measurement: one posture, the newest build, release with the
    /// server's allocator, on the benchmark machine and never on this host (owner,
    /// 2026-10-19), from build-v12-pod.sh's `t/engram_server-lib`:
    /// `TMPDIR=<a directory with 12 GB free> ./engram_server-lib --ignored
    /// --exact audit::tests::what_a_start_costs_at_a_hundred_million_identities
    /// --nocapture --test-threads 1`. `ENGRAM_START_COST_IDENTITIES` names a
    /// smaller count, a point the figures a million identities extrapolate
    /// from; `ENGRAM_START_COST_DIR` a directory to build the table in and
    /// keep, or one an earlier run built there, to open again.
    #[test]
    #[ignore = "a measurement, the benchmark machine's (L-1738)"]
    fn what_a_start_costs_at_a_hundred_million_identities() {
        const OPEN: &str = "ENGRAM_START_COST_OPEN";
        const PER_TENANT: usize = 10_000;
        let ring_in = |dir: &Path| -> Arc<KeyRing> {
            let rng: Arc<dyn KeyRng> = Arc::new(SystemKeyRng::new());
            let table = FileKeyTable::open(&dir.join("keys.table")).expect("the key table");
            Arc::new(KeyRing::new(
                Arc::new(LocalCustodian::new(vec![(1, [5; 32])], Arc::clone(&rng))),
                Arc::new(table) as Arc<dyn KeyTable>,
                rng,
                KeyRingConfig::default(),
            ))
        };
        if let Some(dir) = std::env::var_os(OPEN) {
            // The start, in a process of its own.
            let dir = PathBuf::from(dir);
            let cipher = KeyRingCipher::existing(ring_in(&dir)).expect("the audit key");
            let began = std::time::Instant::now();
            let (t, files) = TableFiles::open(&dir, &cipher).expect("the start");
            let secs = began.elapsed().as_secs_f64();
            let (peak, after) = (crate::process_memory::peak(), crate::process_memory::bytes());
            println!(
                "[L-1738] the start: {secs:.2} s, {} identities read; {} {}, {} {} after",
                t.len(),
                crate::process_memory::PEAK_FIGURE,
                megabytes(peak),
                crate::process_memory::FIGURE,
                megabytes(after)
            );
            println!("[L-1738/figures] {secs} {} {}", t.len(), peak.unwrap_or(0));
            drop((t, files));
            return;
        }
        let n: usize = std::env::var("ENGRAM_START_COST_IDENTITIES")
            .map_or(100_000_000, |v| v.parse().expect("ENGRAM_START_COST_IDENTITIES is a count"));
        let named = std::env::var_os("ENGRAM_START_COST_DIR").map(PathBuf::from);
        let dir = named
            .clone()
            .unwrap_or_else(|| std::env::temp_dir().join(format!("engram-start-cost-{}", std::process::id())));
        if dir.join(INDEX_FILE).exists() {
            println!("[L-1738] the table in {} as an earlier run built it", dir.display());
        } else {
            std::fs::create_dir_all(&dir).expect("mkdir");
            let cipher = KeyRingCipher::new(ring_in(&dir), 0).expect("the audit key");
            let rng = SystemKeyRng::new();
            let (mut t, mut files) = TableFiles::open(&dir, &cipher).expect("a start over no table");
            let began = std::time::Instant::now();
            let tenants = n.div_ceil(PER_TENANT);
            for r in 1..=tenants {
                let realm = Realm(u32::try_from(r).expect("a realm fits a u32"));
                for i in 0..PER_TENANT.min(n - (r - 1) * PER_TENANT) {
                    t.pseudonym(realm, IDP, &format!("user-{i:05}@tenant-{r}.example"), &rng).expect("a subject");
                }
                files.write_subjects(&mut t, &cipher).expect("a pass is written");
            }
            println!(
                "[L-1738] {n} identities of {tenants} tenants built, a pass a tenant, in {:.1} s; {} {}",
                began.elapsed().as_secs_f64(),
                crate::process_memory::PEAK_FIGURE,
                megabytes(crate::process_memory::peak())
            );
        }
        let (segments, bytes) = segments_on_disk(&dir);
        let out = std::process::Command::new(std::env::current_exe().expect("this test's own executable"))
            .args(["--ignored", "--exact", "audit::tests::what_a_start_costs_at_a_hundred_million_identities"])
            .args(["--nocapture", "--test-threads", "1"])
            .env(OPEN, &dir)
            .output()
            .expect("the start's process");
        if named.is_none() {
            let _ = std::fs::remove_dir_all(&dir);
        }
        let said = String::from_utf8_lossy(&out.stdout).into_owned();
        assert!(
            out.status.success(),
            "the start's process failed: {said}{}",
            String::from_utf8_lossy(&out.stderr)
        );
        let figures: Vec<f64> = said
            .lines()
            .find_map(|l| l.strip_prefix("[L-1738/figures] "))
            .expect("the start's process printed no figure")
            .split_whitespace()
            .map(|f| f.parse().expect("a figure"))
            .collect();
        let (secs, read, peak) = (figures[0], figures[1], figures[2]);
        if let Some(line) = said.lines().find(|l| l.starts_with("[L-1738] the start")) {
            println!("{line}");
        }
        let millions = read / 1e6;
        println!(
            "[L-1738] {segments} segments of {bytes} bytes; a million identities: {:.3} s of the start, {:.0} segments, \
             {:.0} MB of them, {:.0} MB at the peak; at 100 million so, {:.0} s",
            secs / millions,
            segments as f64 / millions,
            bytes as f64 / 1e6 / millions,
            peak / 1e6 / millions,
            secs / millions * 100.0
        );
        assert_eq!(read as usize, n, "the start read {read} identities of the {n} built");
    }

    /// What writing every tenant's parties costs the trail's passes at
    /// 10,000 tenants, each tenant's realm at its bound of 1,024 (L-1737;
    /// the owner's item 48). Each tenant's realm names a new party, so every
    /// realm's file is due, and the passes write them, each at most
    /// [`PARTY_FILES_A_PASS`] files and [`PARTY_BYTES_A_PASS`] bytes, each
    /// file a write, its sync, a rename and its directory's sync, on the one
    /// thread every tenant's records wait on while it does; then every
    /// realm's changes again and the stop writes them all. The seconds a
    /// pass took (its median and its most), its files, bytes and syncs, how
    /// many passes the last realm waited, and the stop's seconds.
    ///
    /// A measurement: one posture, the newest build, release with the
    /// server's allocator, on the benchmark machine and never on this host (owner,
    /// 2026-10-19), from build-v12-pod.sh's `t/engram_server-lib`:
    /// `TMPDIR=<a directory with 3 GB free> ./engram_server-lib --ignored
    /// --exact audit::tests::what_writing_every_tenants_parties_costs_the_trails_passes
    /// --nocapture --test-threads 1`. `ENGRAM_PARTIES_EACH` names another
    /// count of parties each tenant holds.
    #[test]
    #[ignore = "a measurement, the benchmark machine's (L-1737)"]
    fn what_writing_every_tenants_parties_costs_the_trails_passes() {
        const TENANTS: u32 = 10_000;
        let each: usize = std::env::var("ENGRAM_PARTIES_EACH")
            .map_or(engram_audit::REALM_LOGIN_PARTIES, |v| v.parse().expect("ENGRAM_PARTIES_EACH is a count"));
        let dir = table_dir("parties-cost");
        let cipher = table_cipher();
        let rng = SystemKeyRng::new();
        let address = |r: u32, i: usize| format!("2001:db8:{:x}:{:x}::{i:x}", r >> 16, r & 0xffff);
        let mut table = Subjects::new();
        for r in 1..=TENANTS {
            for i in 0..each {
                table.source_pseudonym(Realm(r), &address(r, i), Held::ByLogin, &rng).expect("a party");
            }
        }
        // As the 10,000-tenant test above puts them: a start's move, its
        // record first, each realm's file in place, unsynced.
        write_whole(&dir, cipher.as_ref(), &table);
        put_a_moves_record(&dir, cipher.as_ref());
        put_party_files(&dir, cipher.as_ref(), &table, (1..=TENANTS).map(Realm));
        let whole = table.encode_parties().len();
        drop(table);
        let (subjects, mut files) = TableFiles::open(&dir, cipher.as_ref()).expect("the table opens");
        let mut log = AuditLog::open(
            &dir.join("audit.wal"),
            Arc::clone(&cipher),
            Arc::new(SystemKeyRng::new()),
            Retention::default(),
            Box::new(MemoryBeacons::default()),
            100,
        )
        .expect("a new chain")
        .with_subjects(subjects);
        let health = table_health();
        files.save(&mut log, cipher.as_ref(), 0, false, &health);
        let name_one_each = |log: &mut AuditLog, i: usize| {
            for r in 1..=TENANTS {
                log.subjects_mut().source_pseudonym(Realm(r), &address(r, i), Held::ByLogin, &rng).expect("a party");
            }
        };
        name_one_each(&mut log, each);
        let mut passes: Vec<(f64, usize, u64)> = Vec::new();
        let mut now = 2 * PARTIES_WRITTEN_EVERY_MS;
        while !log.subjects_mut().unwritten_party_files().is_empty() {
            assert!(passes.len() < 4 * TENANTS as usize, "the passes never wrote every tenant's parties");
            files.most_party_files = 0;
            let before = health.table_bytes.load(Ordering::SeqCst);
            let began = std::time::Instant::now();
            files.save(&mut log, cipher.as_ref(), now, false, &health);
            let secs = began.elapsed().as_secs_f64();
            passes.push((secs, files.most_party_files, health.table_bytes.load(Ordering::SeqCst) - before));
            now += 1;
        }
        name_one_each(&mut log, each + 1);
        let began = std::time::Instant::now();
        files.save(&mut log, cipher.as_ref(), now, true, &health);
        let stop = began.elapsed().as_secs_f64();
        let left = log.subjects_mut().unwritten_party_files().len();
        drop(log);
        let _ = std::fs::remove_dir_all(&dir);
        let mut secs: Vec<f64> = passes.iter().map(|p| p.0).collect();
        secs.sort_by(f64::total_cmp);
        let (most_files, most_bytes) = passes.iter().fold((0, 0), |(f, b), p| (f.max(p.1), b.max(p.2)));
        println!(
            "[L-1737] {TENANTS} tenants of {each} parties each, {whole} bytes of them: every tenant's changed, written \
             in {} passes, a pass {:.4} s at the median and {:.4} s at most, {:.2} s in all; a pass at most {most_files} \
             files, {} syncs (each file's and its directory's), {most_bytes} bytes; the stop, every tenant's changed \
             again: {stop:.2} s, {} syncs",
            passes.len(),
            secs[secs.len() / 2],
            secs[secs.len() - 1],
            secs.iter().sum::<f64>(),
            2 * most_files,
            2 * TENANTS
        );
        assert_eq!(left, 0, "the stop left {left} realms' parties unwritten");
        assert!(most_files <= PARTY_FILES_A_PASS, "a pass wrote {most_files} files, past its bound");
    }

    /// Repetitions counted before an erasure are written before it
    /// (remediation plan M35), under the pseudonyms it unlinks. A count waits
    /// in memory, naming its latest repetition's actor and claim in the
    /// clear, until its interval ends; written then, after the erasure, it
    /// was pseudonymised afresh, and every export from then on resolved it to
    /// the erased subject, though it stands for acts made before the erasure.
    ///
    /// The trail runs on this thread over a channel laid out beforehand: a
    /// pass that takes the erasure, and a later one that stops.
    #[test]
    fn a_repetition_counted_before_an_erasure_is_not_written_under_a_fresh_pseudonym() {
        let dir = std::env::temp_dir().join(format!("engram-trail-erased-count-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("mkdir");
        let rng: Arc<dyn KeyRng> = Arc::new(SystemKeyRng::new());
        let ring = Arc::new(KeyRing::new(
            Arc::new(LocalCustodian::new(vec![(1, [5; 32])], Arc::clone(&rng))),
            Arc::new(MemoryKeyTable::new()) as Arc<dyn KeyTable>,
            Arc::clone(&rng),
            KeyRingConfig::default(),
        ));
        let cipher: Arc<dyn AuditCipher> = Arc::new(KeyRingCipher::new(ring, 0).expect("the audit key"));
        let wal = dir.join("audit.wal");
        let mut log = AuditLog::open(
            &wal,
            Arc::clone(&cipher),
            rng,
            Retention::default(),
            Box::new(MemoryBeacons::default()),
            100,
        )
        .expect("a new chain");
        let at = crate::unix_ms();
        let source = "198.51.100.7";
        let failed = || {
            AuditEvent::auth_failed("basic", "the credentials did not verify")
                .naming(Some(Party::source(source)), Some(Party::claimed("local", "alice")))
        };
        let denied = || {
            AuditEvent::denied("WRITE", engram_audit::SchemaName("7/1".into()), engram_audit::StatementDigest([0; 32]))
        };
        let alice = (Realm(7), "local", "alice");
        let repeats = Arc::new(RepeatCounts::new());
        // Two refusals naming alice, each its interval's first, on the
        // record — a failed logon claiming her, and a statement of hers
        // denied — and two repetitions of each counted behind it.
        for (connection, realm, actor, charge, event) in [
            (
                1,
                SYSTEM_REALM,
                None,
                Charge {
                    share: AuditShare::unauthenticated(source),
                    repeats: Repeats::BySource(source),
                },
                failed(),
            ),
            (
                2,
                Realm(7),
                Some(alice),
                Charge {
                    share: AuditShare::Realm(Realm(7)),
                    repeats: Repeats::ByActor,
                },
                denied(),
            ),
        ] {
            let acting = actor.map(|(realm, issuer, subject)| Actor { realm, issuer, subject });
            log.append(at, realm, acting, Some(connection), event.clone()).expect("the first");
            let key = || RepeatKey::new(&charge, realm, actor, &event).expect("it repeats");
            let latest = || Latest {
                at_ms: at,
                realm,
                actor: actor.map(|(r, i, s)| (r, i.to_string(), s.to_string())),
                connection: Some(10 + connection),
                event: event.clone(),
            };
            let Seen::First(Some(first)) = repeats.see(key(), at, latest) else {
                panic!("connection {connection}'s refusal is not its interval's tracked first");
            };
            repeats.taken(&first);
            for _ in 0..2 {
                assert!(matches!(repeats.see(key(), at, latest), Seen::Counted), "a repetition was not counted");
            }
        }
        let (tx, rx) = sync_channel(16);
        let (done, erased) = channel();
        tx.send(Cmd::Erase(Erase {
            issuer: "local".into(),
            subject: "alice".into(),
            at_ms: at,
            request: None,
            held: BTreeSet::new(),
            done,
        }))
        .expect("the erasure");
        // A batch of one: the erasure's pass takes this, and the stop is the
        // next pass's.
        tx.send(Cmd::Record(Msg {
            at_ms: at,
            realm: SYSTEM_REALM,
            actor: None,
            connection: Some(3),
            event: AuditEvent::tls_refused(),
            share: None,
            claim: None,
            done: None,
            act: None,
            offered_us: crate::mono_micros(),
        }))
        .expect("a record");
        let (asked, _answered) = channel();
        tx.send(Cmd::Stop(asked)).expect("the stop");
        let health = Health {
            refusing: Arc::new(AtomicBool::new(false)),
            paused: Arc::new(std::sync::Mutex::new(())),
            queue: 1,
            shares: Arc::new(Shares::new(16)),
            lazy_room: Arc::new(LazyRoom::new(16)),
            repeats,
            log_refused: Arc::default(),
            answered: Arc::default(),
            sync_delay: Arc::default(),
            losses: Arc::new(std::sync::Mutex::new(Losses {
                durable: 0,
                dropped: 0,
                since: 0,
                after_stop: 0,
            })),
            fail_open: false,
            rotate_every_ms: crate::config::DEFAULT_ROTATION_INTERVAL_SECS * 1000,
            unsent_max_mb: None,
            fail_sync: Arc::default(),
            fail_beacon: Arc::default(),
            cut_syncs_short: Arc::default(),
            fail_made_for: Arc::default(),
            table_writes: Arc::default(),
            table_bytes: Arc::default(),
            table_most: Arc::default(),
            batches: Arc::default(),
        };
        run(log, rx, Arc::clone(&cipher), Vec::new(), SubjectExport::Pseudonymous, TableFiles::new(&dir), dir.clone(), health);
        assert_eq!(erased.try_recv(), Ok(Ok(2)), "alice's own pseudonym in realm 7 and her claim were not erased");

        // What the chain holds, and whom the table the trail left resolves
        // each pseudonym to.
        let (_, entries, _) = engram_log::Wal::open_anchored(&wal).expect("read the chain");
        let records: Vec<AuditRecord> = entries.iter().map(|e| open_entry(cipher.as_ref(), e).expect("open")).collect();
        let subjects = read_subject_table(&dir, cipher.as_ref()).expect("the subject table");
        let _ = std::fs::remove_dir_all(&dir);
        let erasure = records
            .iter()
            .position(|r| matches!(r.event, AuditEvent::Erased { .. }))
            .expect("the erasure is on the record");
        let counts: Vec<usize> = (0..records.len()).filter(|&i| records[i].count == 2).collect();
        assert_eq!(counts.len(), 2, "the two counts are not on the record: {records:#?}");
        for (i, r) in records.iter().enumerate().skip(erasure) {
            let named = [r.actor, r.event.claimed().and_then(Party::pseudonym)];
            for p in named.into_iter().flatten() {
                assert_ne!(
                    subjects.resolve(p),
                    Some(("local", "alice")),
                    "record {i}, after the erasure, names the erased subject under a fresh pseudonym: {r:#?}"
                );
            }
        }
        assert!(
            counts.iter().all(|&i| i < erasure),
            "repetitions counted before the erasure were written after it: counts at {counts:?}, the erasure at {erasure}"
        );
    }

    /// An erasure is answered once the subject table on disk holds it
    /// (remediation plan M35): a restart from the table as it was would link
    /// the subject to its records again. While the table cannot be written,
    /// the erasure is refused, and so is every erasure after it, though
    /// there is nothing left to erase: the table still holds the first. Once
    /// a pass writes the table, an erasure is answered.
    #[test]
    fn an_erasure_is_refused_until_the_subject_table_on_disk_holds_it() {
        let dir = std::env::temp_dir().join(format!("engram-trail-erasure-unwritten-{}", std::process::id()));
        let (trail, _, _, _) = served(&dir, FullPolicy::FailClosed, BEACON_INTERVAL_MS);
        let wait = Duration::from_secs(10);
        // The table's segments are written in a directory of their own,
        // which a file in its place keeps from being made.
        let blocked = dir.join(SEGMENTS_DIR);
        std::fs::write(&blocked, b"").expect("block the subject table");
        trail
            .durable(Realm(7), Some((Realm(7), "local", "alice")), Some(1), AuditEvent::tls_refused(), wait)
            .expect("alice is on the record");
        assert_eq!(
            trail.erase_subject("local", "alice", wait),
            Err(ErasureUnconfirmed::Unconfirmed),
            "an erasure the subject table on disk does not hold was confirmed"
        );
        assert_eq!(
            trail.erase_subject("local", "alice", wait),
            Err(ErasureUnconfirmed::Unconfirmed),
            "an erasure was confirmed while the table on disk still held the subject"
        );
        std::fs::remove_file(&blocked).expect("unblock the subject table");
        assert_eq!(
            trail.erase_subject("local", "alice", wait),
            Ok(0),
            "an erasure was refused once the table could be written, or the first was not done"
        );
        assert!(trail.stop(wait), "the trail did not stop");
        let _ = std::fs::remove_dir_all(&dir);
    }

    // ─── The audit follow-ups: stops, waits, a ring that outlives a trail ──

    /// A key ring of its own, holding no key.
    fn a_ring() -> Arc<KeyRing> {
        let rng: Arc<dyn KeyRng> = Arc::new(SystemKeyRng::new());
        Arc::new(KeyRing::new(
            Arc::new(LocalCustodian::new(vec![(1, [5; 32])], Arc::clone(&rng))),
            Arc::new(MemoryKeyTable::new()) as Arc<dyn KeyTable>,
            rng,
            KeyRingConfig::default(),
        ))
    }

    /// A trail [`start`] starts in `dir` over `ring`, as the server's boot
    /// starts one, with `settings`.
    fn started(dir: &Path, ring: &Arc<KeyRing>, settings: &AuditSettings) -> AuditHandle {
        let place = AuditPlace {
            dir: dir.join("audit"),
            beacons: dir.join("audit.beacons"),
            config: None,
        };
        let boot = BootReport {
            source: "the audit follow-ups' tests".into(),
            digest: "0".into(),
            weakened: Vec::new(),
        };
        start(settings, &place, Arc::clone(ring), boot).expect("the trail starts")
    }

    /// A trail's records, opened with the audit key `ring` holds, once its
    /// thread has ended.
    fn records_of(dir: &Path, ring: &Arc<KeyRing>) -> Vec<AuditRecord> {
        let cipher = KeyRingCipher::new(Arc::clone(ring), 0).expect("the audit key");
        let (_, entries, _) = engram_log::Wal::open_anchored(&dir.join("audit/audit.wal")).expect("read the chain");
        entries.iter().map(|e| open_entry(&cipher, e).expect("open")).collect()
    }

    /// A line for a syslog collector, as long as its octet count says.
    fn a_line() -> syslog::Line {
        syslog::Line {
            seq: 0,
            frame: "17 <109>1 - owed line".to_string(),
        }
    }

    /// A syslog sender whose trail has stopped while its collector is down
    /// goes on trying to deliver what it still holds for a bound, then gives
    /// it up, counted, and ends. It returned only once its backlog was empty,
    /// so with the collector unreachable it reconnected every half second
    /// for the life of the process, after its trail and its database were
    /// gone.
    #[test]
    fn a_syslog_sender_whose_trail_stopped_gives_up_what_it_owes_within_its_bound() {
        // A port that refuses connections: bound, and let go.
        let port = std::net::TcpListener::bind("127.0.0.1:0")
            .and_then(|l| l.local_addr())
            .expect("a port")
            .port();
        let dropped = counters::EXPORT_DROPPED.load(Ordering::Relaxed);
        let (to, thread) = syslog::start_owing(
            format!("127.0.0.1:{port}"),
            false,
            None,
            None,
            Arc::default(),
            Duration::from_millis(300),
        )
        .expect("the sender starts");
        to.lines.send(a_line()).expect("a line for the collector");
        // The trail stops: its end of the channel goes.
        drop(to);
        let deadline = std::time::Instant::now() + Duration::from_secs(10);
        while !thread.is_finished() && std::time::Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(20));
        }
        assert!(
            thread.is_finished(),
            "the syslog sender of a stopped trail went on for 10 s past its bound of 300 ms, its collector down"
        );
        thread.join().expect("the sender ended without a panic");
        assert!(
            counters::EXPORT_DROPPED.load(Ordering::Relaxed) > dropped,
            "the line the sender gave up is not counted dropped"
        );
    }

    /// Once a syslog sender has seen its trail stopped, no attempt to reach
    /// the collector runs past what it still owes: a collector that takes
    /// the connection and never answers the handshake holds the attempt for
    /// the time left, not for the ten seconds an attempt may otherwise wait.
    /// Looked at only between attempts, the bound let an attempt begun just
    /// before it run its whole wait past it; and a stop the sender found
    /// with its lines was not seen until an attempt later.
    ///
    /// The trail stops before the sender takes the line it owes, so every
    /// attempt it makes is one after the stop. Over TLS, verifying the
    /// collector against the tests' authority, as a production target is.
    #[test]
    fn a_syslog_sender_whose_trail_stopped_holds_no_attempt_past_what_it_owes() {
        let collector = std::net::TcpListener::bind("127.0.0.1:0").expect("a collector");
        let port = collector.local_addr().expect("its port").port();
        // Takes each connection, and never answers its handshake.
        let held = Arc::new(std::sync::Mutex::new(Vec::new()));
        {
            let held = Arc::clone(&held);
            std::thread::spawn(move || {
                for s in collector.incoming().flatten() {
                    lock(&held).push(s);
                }
            });
        }
        let (tx, rx) = sync_channel(16);
        tx.send(a_line()).expect("a line for the collector");
        drop(tx);
        let dropped = counters::EXPORT_DROPPED.load(Ordering::Relaxed);
        let at = std::time::Instant::now();
        let sender = std::thread::spawn(move || {
            syslog::run(
                format!("127.0.0.1:{port}"),
                "localhost".into(),
                Some(engram_test_tls::pki().client_config()),
                rx,
                Arc::default(),
                Arc::default(),
                Duration::from_millis(300),
            )
        });
        let deadline = at + Duration::from_secs(5);
        while !sender.is_finished() && std::time::Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(20));
        }
        let took = at.elapsed();
        assert!(
            sender.is_finished(),
            "the syslog sender of a stopped trail went on for {took:?}, past the 300 ms it owed, its collector silent"
        );
        sender.join().expect("the sender ended without a panic");
        assert!(!lock(&held).is_empty(), "the fixture: the sender never reached the collector");
        assert!(
            counters::EXPORT_DROPPED.load(Ordering::Relaxed) > dropped,
            "the line the sender gave up is not counted dropped"
        );
    }

    /// A lazy event offered to a trail that has stopped is dropped and
    /// counted as every dropped lazy event is, whichever way it is offered —
    /// and owed to no record, since the trail writes none again: no report
    /// of it is kept for one.
    ///
    /// Counted by the trail's own count of them, one an offer: the process's
    /// counter is every trail's, and the tests beside this one drop lazy
    /// events into it by the million, so a rise in it says nothing of
    /// which way of offering one counted it.
    #[test]
    fn a_lazy_event_offered_to_a_stopped_trail_is_counted_and_owed_to_no_record() {
        let dir = std::env::temp_dir().join(format!("engram-trail-stopped-lazy-{}", std::process::id()));
        let (trail, _, _, _) = served(&dir, FullPolicy::FailClosed, BEACON_INTERVAL_MS);
        assert!(trail.stop(Duration::from_secs(10)), "the trail did not stop");
        let before = counters::LAZY_DROPPED.load(Ordering::Relaxed);
        trail.lazy(Realm(3), Some(1), AuditEvent::session_opened(false));
        assert_eq!(
            lock(&trail.losses).after_stop,
            1,
            "a lazy event offered to a stopped trail was not counted dropped"
        );
        trail.lazy_charged(AuditShare::Realm(Realm(3)), Realm(3), Some(2), AuditEvent::session_opened(false));
        assert_eq!(
            lock(&trail.losses).after_stop,
            2,
            "a lazy event charged to a share and offered to a stopped trail was not counted dropped"
        );
        assert!(
            counters::LAZY_DROPPED.load(Ordering::Relaxed) >= before + 2,
            "the process's count of dropped lazy events does not hold the two a stopped trail dropped"
        );
        assert_eq!(
            lock(&trail.losses).dropped,
            0,
            "a lazy event offered to a stopped trail is owed to a record the trail will never write"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A stop that waits on a stalled trail — its thread held mid-pass, as a
    /// stalled fsync holds it — returns at its bound, says the beacon was not
    /// confirmed, and leaves the thread where it is, reported running: a join
    /// would wait on it for as long as it is stuck, and a database's close,
    /// and the binary's stop, asked for a bound. Once the thread runs again
    /// it ends, and the next stop joins it.
    #[test]
    fn a_stop_of_a_stalled_trail_returns_at_its_bound_and_leaves_its_thread_running() {
        let dir = std::env::temp_dir().join(format!("engram-trail-stalled-stop-{}", std::process::id()));
        let (trail, _, _, _) = served(&dir, FullPolicy::FailClosed, BEACON_INTERVAL_MS);
        trail
            .durable(Realm(3), None, Some(1), AuditEvent::tls_refused(), Duration::from_secs(10))
            .expect("the control: the trail runs");
        let stalled = trail.pause();
        let stopping = {
            let trail = trail.clone();
            std::thread::spawn(move || {
                let at = std::time::Instant::now();
                let beaconed = trail.stop(Duration::from_millis(300));
                (beaconed, at.elapsed(), trail.running())
            })
        };
        let deadline = std::time::Instant::now() + Duration::from_secs(5);
        while !stopping.is_finished() && std::time::Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(10));
        }
        let returned = stopping.is_finished();
        drop(stalled);
        let (beaconed, took, running) = stopping.join().expect("the stop");
        assert!(returned, "a stop bounded at 300 ms waited {took:?} on a stalled trail, until it ran again");
        assert!(!beaconed, "a stalled trail's stop confirmed a beacon");
        assert!(running, "a stop that left the trail's thread stalled says it is not running");
        trail.stop(Duration::from_secs(10));
        assert!(!trail.running(), "the trail's thread, running again, was not joined by the next stop");
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A trail drops what is past its retention on its first pass, not one
    /// rotation interval after it starts: a server restarted more often than
    /// `rotation_interval_secs` never rotated, and its chain grew without
    /// bound. The legal holds are the trail's before its thread starts, so a
    /// rotation at once keeps what a hold keeps.
    #[test]
    fn a_trail_drops_what_is_past_its_retention_on_its_first_pass() {
        let dir = std::env::temp_dir().join(format!("engram-trail-first-rotation-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join("audit")).expect("mkdir");
        let ring = a_ring();
        let wal = dir.join("audit/audit.wal");
        {
            // A chain whose first record is long past its retention.
            let cipher: Arc<dyn AuditCipher> = Arc::new(KeyRingCipher::new(Arc::clone(&ring), 0).expect("the audit key"));
            let mut log = AuditLog::open(
                &wal,
                cipher,
                Arc::new(SystemKeyRng::new()),
                Retention::default(),
                Box::new(FileBeacons::new(dir.join("audit.beacons"))),
                100,
            )
            .expect("a new chain");
            log.record(1, Realm(3), None, Some(1), AuditEvent::tls_refused()).expect("a record of 1970");
            log.beacon_if_advanced().expect("its beacon");
        }
        let settings = AuditSettings {
            rotation_interval_secs: 3_600,
            ..AuditSettings::default()
        };
        let trail = started(&dir, &ring, &settings);
        let deadline = std::time::Instant::now() + Duration::from_secs(10);
        let first_seq = || engram_log::Wal::scan_file(&wal).map_or(0, |s| s.anchor.first_seq);
        while first_seq() == 0 && std::time::Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(50));
        }
        let rotated = first_seq();
        assert!(trail.stop(Duration::from_secs(10)), "the trail did not stop");
        let _ = std::fs::remove_dir_all(&dir);
        assert_eq!(
            rotated, 1,
            "a trail whose chain held a record past its retention kept it for 10 s after it started: its first \
             rotation waits an interval"
        );
    }

    /// A key ring that outlives the trail it told — a store, or a ring, a
    /// program hands one database after another — holds what it makes once
    /// that trail has stopped, and tells it to the next trail it is given,
    /// as it holds what it makes before any trail is there. It went on
    /// telling the stopped trail, which dropped every key made between the
    /// two trails with no report of the loss on either.
    #[test]
    fn a_ring_whose_trail_stopped_holds_its_key_events_for_the_next_trail() {
        let dir = std::env::temp_dir().join(format!("engram-trail-ring-reused-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let ring = a_ring();
        let first = started(&dir.join("first"), &ring, &AuditSettings::default());
        assert!(first.stop(Duration::from_secs(10)), "the first trail did not stop");
        // One made while the stopped trail's handle is still held, one after
        // it has gone.
        let held = ring.provision(Realm(9), crate::unix_ms()).expect("a key made between the trails");
        drop(first);
        let after = ring.create_column_key(Realm(9), crate::unix_ms()).expect("another");
        let second = started(&dir.join("second"), &ring, &AuditSettings::default());
        second
            .durable(Realm(3), None, Some(1), AuditEvent::tls_refused(), Duration::from_secs(10))
            .expect("a record after the keys");
        assert!(second.stop(Duration::from_secs(10)), "the second trail did not stop");
        let made: Vec<u32> = records_of(&dir.join("second"), &ring)
            .into_iter()
            .filter_map(|r| match r.event {
                AuditEvent::Key { op, key_realm: Realm(9), epoch, .. } if op == "create" => Some(epoch),
                _ => None,
            })
            .collect();
        let _ = std::fs::remove_dir_all(&dir);
        assert_eq!(
            made,
            vec![held.epoch.0, after.epoch.0],
            "the keys made between the two trails are not on the second trail"
        );
    }

    /// A certificate reload whose record the trail is slow to make durable
    /// gives way to a stop: the reloader's wait is cut short, and the reload
    /// is not made. It waited the trail's ten seconds whatever the stop, and
    /// held the database's close that long for the reloader's thread.
    #[test]
    fn a_reload_record_waited_for_through_a_stalled_trail_gives_way_to_a_stop() {
        let dir = std::env::temp_dir().join(format!("engram-trail-reload-stop-{}", std::process::id()));
        let (trail, _, _, _) = served(&dir, FullPolicy::FailClosed, BEACON_INTERVAL_MS);
        let ctl = crate::control::Control::new();
        let stalled = trail.pause();
        let waiting = {
            let (trail, ctl) = (trail.clone(), Arc::clone(&ctl));
            std::thread::spawn(move || {
                let loaded = crate::tls::Loaded {
                    certificate: [7; 32],
                    trust: Vec::new(),
                };
                let at = std::time::Instant::now();
                let made = crate::tls::record_reload_unless(Some(&trail), "tls reload", &loaded, &|| ctl.stopping());
                (made, at.elapsed())
            })
        };
        std::thread::sleep(Duration::from_millis(200));
        ctl.stop();
        let deadline = std::time::Instant::now() + Duration::from_secs(5);
        while !waiting.is_finished() && std::time::Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(10));
        }
        let returned = waiting.is_finished();
        drop(stalled);
        let (made, took) = waiting.join().expect("the reloader");
        assert!(returned, "a reload's wait for its record held a stop for {took:?}");
        assert!(!made, "a reload whose record a stop cut short was made");
        trail.stop(Duration::from_secs(10));
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// What the boot finishes — a dropped graph's live key generations it
    /// destroys, a drop or a reseal it goes on with, shredded values it
    /// deletes — waits for its record on the `backfill-resume` thread
    /// ([`crate::boot_recorder`]), and that wait gives way to a stop: the
    /// record is then not taken, and what it was to record waits for the
    /// next start. It waited ten seconds for each record whatever the stop,
    /// so a close during a stalled trail found the thread still running,
    /// kept the data directory's lock and exited 1.
    #[test]
    fn a_boot_record_waited_for_through_a_stalled_trail_gives_way_to_a_stop() {
        let dir = std::env::temp_dir().join(format!("engram-trail-boot-record-stop-{}", std::process::id()));
        let (trail, _, _, _) = served(&dir, FullPolicy::FailClosed, BEACON_INTERVAL_MS);
        let ctl = crate::control::Control::new();
        let stalled = trail.pause();
        let waiting = {
            let record = crate::boot_recorder(Some(trail.clone()), Arc::clone(&ctl));
            std::thread::spawn(move || {
                let op = "destroy column key generations of a dropped namespace at boot";
                let at = std::time::Instant::now();
                let taken = record(Realm(3), AuditEvent::namespace_key(op, Realm(3), engram_key::Namespace(1), 0));
                (taken, at.elapsed())
            })
        };
        std::thread::sleep(Duration::from_millis(200));
        ctl.stop();
        let deadline = std::time::Instant::now() + Duration::from_secs(5);
        while !waiting.is_finished() && std::time::Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(10));
        }
        let returned = waiting.is_finished();
        drop(stalled);
        let (taken, took) = waiting.join().expect("the boot's resumes");
        assert!(returned, "a boot record's wait held a stop for {took:?}");
        assert!(
            taken.as_ref().is_err_and(|why| why.contains("stopping")),
            "a boot record a stop cut short was answered {taken:?}, not refused as the database stopping"
        );
        trail.stop(Duration::from_secs(10));
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A scheduled rotation of a tenant's key — and of the audit trail's own
    /// key and the bookmarks', made by the same schedule — waits for its
    /// record, as a column key's and the keystore root's do (the owner's
    /// decision of 2026-10-17): a trail too full to take it at once takes it
    /// once it has room. It was offered without a wait, and a trail with no
    /// room for such records dropped it and only counted it, under
    /// `fail_closed` too, so the trail never showed the rotation.
    #[test]
    fn a_scheduled_tenant_key_rotation_under_a_full_trail_with_fail_closed_waits_for_its_record() {
        let dir = std::env::temp_dir().join(format!("engram-trail-scheduled-rotation-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let ring = a_ring();
        let settings = AuditSettings::default();
        assert_eq!(settings.full_policy, FullPolicy::FailClosed, "the control: a trail fails closed unless told otherwise");
        let trail = started(&dir, &ring, &settings);
        // A tenant's key on a ring of its own, due at the schedule's first
        // check.
        let tenants = a_ring();
        let first = tenants
            .provision(Realm(9), crate::unix_ms().saturating_sub(60_000))
            .expect("a tenant's key")
            .epoch;
        let ctl = crate::control::Control::new();
        let durable = {
            let _stalled = trail.pause();
            // Lazy events until the trail drops one: it has no room left for
            // a record its caller does not wait for.
            let mut offered = 0u64;
            while lock(&trail.losses).dropped == 0 {
                trail.lazy(Realm(3), Some(offered), AuditEvent::session_opened(false));
                offered += 1;
                assert!(offered < 100_000, "the stalled trail took every lazy event offered");
            }
            let (dropped, durable) = {
                let l = lock(&trail.losses);
                (l.dropped, l.durable)
            };
            crate::at_rest::spawn_rotation_on(&ctl, Arc::clone(&tenants), None, 1, 0, Duration::from_secs(3_600), Some(trail.clone()));
            let deadline = std::time::Instant::now() + Duration::from_secs(10);
            while tenants.current_epoch(Realm(9)).ok() == Some(first) && std::time::Instant::now() < deadline {
                std::thread::sleep(Duration::from_millis(10));
            }
            assert_ne!(
                tenants.current_epoch(Realm(9)).ok(),
                Some(first),
                "the fixture: the schedule did not rotate the tenant's key"
            );
            // A record offered without a wait is dropped as it is offered:
            // given a second to show as dropped before the trail runs again.
            let deadline = std::time::Instant::now() + Duration::from_secs(1);
            while lock(&trail.losses).dropped == dropped && std::time::Instant::now() < deadline {
                std::thread::sleep(Duration::from_millis(10));
            }
            durable
        };
        // The trail runs again, and writes what its channel holds.
        let deadline = std::time::Instant::now() + Duration::from_secs(10);
        while lock(&trail.losses).durable == durable && std::time::Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(10));
        }
        ctl.stop();
        let left = ctl.join(Duration::from_secs(15));
        assert!(trail.stop(Duration::from_secs(10)), "the trail did not stop");
        let rotations: Vec<u32> = records_of(&dir, &ring)
            .into_iter()
            .filter_map(|r| match r.event {
                AuditEvent::Key { op, key_realm: Realm(9), epoch, .. } if op == "rotate" => Some(epoch),
                _ => None,
            })
            .collect();
        let _ = std::fs::remove_dir_all(&dir);
        assert!(left.is_empty(), "the schedule's thread did not end with its database: {left:?}");
        assert_eq!(
            rotations,
            vec![tenants.current_epoch(Realm(9)).expect("the tenant's key").0],
            "a scheduled rotation of a tenant's key, made while the trail was full, is not on the trail: its record was dropped"
        );
    }

    /// An erasure a crash cut short after its records were on disk, and
    /// before the subject table was, is finished by the next start (the
    /// owner's decision of 2026-10-17): before the trail takes any record
    /// but the start's configuration record, the start writes the table
    /// without the subject, and records that it did,
    /// under each pseudonym's realm. The table on disk linked the subject to
    /// its records again for good, though the trail said it was erased.
    ///
    /// The crash is a trail that cannot write its table — a directory where
    /// the table's file is made — stopped: the erasure's records are on disk,
    /// and the table there is the one from before it.
    #[test]
    fn an_erasure_cut_by_a_crash_between_its_erased_record_and_the_subject_table_is_finished_at_the_next_start() {
        let dir = std::env::temp_dir().join(format!("engram-trail-erasure-cut-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let ring = a_ring();
        let settings = AuditSettings::default();
        let wait = Duration::from_secs(10);
        // The subject table on disk, as a start reads it.
        let on_disk = || -> Option<Subjects> {
            let cipher = KeyRingCipher::new(Arc::clone(&ring), 0).expect("the audit key");
            read_subject_table(&dir.join("audit"), &cipher).ok()
        };
        let holds_alice = || on_disk().is_some_and(|t| t.acts_under(Realm(7), "local", "alice"));

        let trail = started(&dir, &ring, &settings);
        trail
            .durable(Realm(7), Some((Realm(7), "local", "alice")), Some(1), AuditEvent::tls_refused(), wait)
            .expect("alice is on the record");
        let deadline = std::time::Instant::now() + wait;
        while !holds_alice() && std::time::Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(20));
        }
        assert!(holds_alice(), "the fixture: alice never reached the subject table on disk");
        // A segment is written again through a file beside it, which a
        // directory in its place keeps from being made.
        let blocked = block_the_segments(&dir);
        assert_eq!(
            trail.erase_subject("local", "alice", wait),
            Err(ErasureUnconfirmed::Unconfirmed),
            "the fixture: an erasure the table on disk does not hold was confirmed"
        );
        assert!(trail.stop(wait), "the trail did not stop");
        drop(trail);
        unblock(&blocked);
        let erased: Vec<(Realm, String)> = records_of(&dir, &ring)
            .into_iter()
            .filter_map(|r| match r.event {
                AuditEvent::Erased { pseudonym } => Some((r.realm, pseudonym.to_hex())),
                _ => None,
            })
            .collect();
        assert!(!erased.is_empty(), "the fixture: the erasure's records are not on disk");
        assert!(holds_alice(), "the fixture: the table on disk lost alice without the erasure being finished");

        // The next start.
        let trail = started(&dir, &ring, &settings);
        assert!(trail.stop(wait), "the trail did not stop");
        let linked = table_links_alice(&dir, &ring);
        let finished: Vec<(Realm, String)> = records_of(&dir, &ring)
            .into_iter()
            .filter_map(|r| match r.event {
                AuditEvent::Privileged { op, target: Some(p) } if op == "erasure finished at boot" => Some((r.realm, p.0)),
                _ => None,
            })
            .collect();
        let pending = dir.join("audit").join(ERASURES_FILE).exists();
        let _ = std::fs::remove_dir_all(&dir);
        assert!(
            !linked,
            "the next start left alice linked to her records in the subject table on disk, though the trail says she was erased"
        );
        assert_eq!(finished, erased, "the start's finishing of the erasure is not on the record, under each pseudonym's realm");
        assert!(!pending, "the erasure the start finished is still left for the next");
    }

    /// [`start`], as [`started`] starts a trail in `dir` over `ring`, and
    /// its refusal if it is refused.
    fn starting(dir: &Path, ring: &Arc<KeyRing>, settings: &AuditSettings) -> Result<AuditHandle, String> {
        let place = AuditPlace {
            dir: dir.join("audit"),
            beacons: dir.join("audit.beacons"),
            config: None,
        };
        let boot = BootReport {
            source: "the erasure note's tests".into(),
            digest: "0".into(),
            weakened: Vec::new(),
        };
        start(settings, &place, Arc::clone(ring), boot)
    }

    /// The subject table on disk in `dir`'s trail, as a start reads it:
    /// whether it links `alice` to her pseudonym in realm 7, or why it could
    /// not be read, as it may not be while a trail writes it.
    fn reads_alice(dir: &Path, ring: &Arc<KeyRing>) -> Result<bool, String> {
        reads_linked(dir, ring, "alice")
    }

    /// [`reads_alice`], of `subject` of issuer `local`.
    fn reads_linked(dir: &Path, ring: &Arc<KeyRing>, subject: &str) -> Result<bool, String> {
        let cipher = KeyRingCipher::new(Arc::clone(ring), 0).expect("the audit key");
        read_subject_table(&dir.join("audit"), &cipher).map(|t| t.acts_under(Realm(7), "local", subject))
    }

    /// [`reads_alice`] of a table that must be read: one that cannot is no
    /// answer either way.
    fn table_links_alice(dir: &Path, ring: &Arc<KeyRing>) -> bool {
        reads_alice(dir, ring).expect("the subject table on disk")
    }

    /// Every segment of `dir`'s trail's subject table kept from being written
    /// again: what one holds is written again as a segment of the next
    /// number (L-1738), through a file beside it, and a directory in that
    /// file's place keeps it from being made — for the next few numbers, and
    /// for each segment's own, where its write again went before. The
    /// directories, for [`unblock`].
    fn block_the_segments(dir: &Path) -> Vec<PathBuf> {
        let segments_dir = dir.join("audit").join(SEGMENTS_DIR);
        let segments = segment_files(&segments_dir).expect("the segments");
        assert!(!segments.is_empty(), "the fixture: the subject table has no segment to block");
        let next = segments.iter().map(|(n, _, _)| *n).max().unwrap_or(0) + 1;
        segments
            .into_iter()
            .map(|(_, path, _)| path.with_extension("tmp"))
            .chain((next..next + 4).map(|n| segments_dir.join(format!("{n:08}.tmp"))))
            .inspect(|blocked| std::fs::create_dir(blocked).expect("block the subject table"))
            .collect()
    }

    fn unblock(blocked: &[PathBuf]) {
        for b in blocked {
            std::fs::remove_dir(b).expect("unblock the subject table");
        }
    }

    /// `alice` on the record in realm 7, and in the subject table on disk.
    fn alice_on_the_record(trail: &AuditHandle, dir: &Path, ring: &Arc<KeyRing>) {
        let wait = Duration::from_secs(10);
        trail
            .durable(Realm(7), Some((Realm(7), "local", "alice")), Some(1), AuditEvent::tls_refused(), wait)
            .expect("alice is on the record");
        let deadline = std::time::Instant::now() + wait;
        while !reads_alice(dir, ring).unwrap_or(false) && std::time::Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(20));
        }
        assert!(table_links_alice(dir, ring), "the fixture: alice never reached the subject table on disk");
    }

    /// An erasure whose note — what lets the next start finish it if a crash
    /// cuts it short — cannot be written is refused, naming the note, and
    /// erases nothing: no record of it, and the subject table, in memory and
    /// on disk, still links the subject. Erased without the note, a crash
    /// before the table is written would link the subject again for good,
    /// though the trail says it was erased. The refusal's reason was thrown
    /// away, and the administrator told the erasure may be done.
    #[test]
    fn an_erasure_whose_note_cannot_be_written_is_refused_by_name_and_erases_nothing() {
        let dir = std::env::temp_dir().join(format!("engram-trail-erasure-unnoted-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let ring = a_ring();
        let wait = Duration::from_secs(10);
        let trail = started(&dir, &ring, &AuditSettings::default());
        alice_on_the_record(&trail, &dir, &ring);
        // The note is written through a file beside it, which a directory in
        // its place keeps from being made.
        let blocked = dir.join("audit/erasures.tmp");
        std::fs::create_dir(&blocked).expect("block the note");
        let refused = trail.erase_subject("local", "alice", wait);
        let in_memory = trail.holds_naming("local", "alice", &BTreeSet::from([Realm(7)]), wait);
        assert!(trail.stop(wait), "the trail did not stop");
        drop(trail);
        let erased = records_of(&dir, &ring)
            .into_iter()
            .filter(|r| matches!(r.event, AuditEvent::Erased { .. }))
            .count();
        let on_disk = table_links_alice(&dir, &ring);
        let noted = dir.join("audit").join(ERASURES_FILE).exists();
        let _ = std::fs::remove_dir_all(&dir);
        match refused {
            Err(ErasureUnconfirmed::Unnoted(why)) => {
                assert!(why.contains(ERASURES_FILE) && why.contains("nothing was erased"), "refused, but not by name: {why}")
            }
            other => panic!("an erasure whose note could not be written was answered {other:?}, not refused naming the note"),
        }
        assert_eq!(erased, 0, "an erasure refused for want of its note is on the record");
        assert_eq!(in_memory, Ok(vec![Realm(7)]), "the subject table in memory no longer links alice");
        assert!(on_disk, "the subject table on disk no longer links alice");
        assert!(!noted, "the fixture: a note was written");
    }

    /// An approved erasure the trail made, whose record that it was made for
    /// its request could not be appended, is answered as one the trail did
    /// not confirm (L-1799) — not as one refused for want of its note, which
    /// erased nothing: the erasure is made, the subject table on disk no
    /// longer links the subject, and the chain holds no record that it was
    /// made for the request, so an approval after a restart would not know
    /// that it ran, and asks again ([`AuditHandle::erasure_made_for`]).
    #[test]
    fn an_erasure_made_whose_record_for_its_request_cannot_be_appended_is_answered_unconfirmed() {
        const REQUEST: &str = "r-000000000007";
        let dir = std::env::temp_dir().join(format!("engram-trail-erasure-made-for-refused-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let ring = a_ring();
        let wait = Duration::from_secs(10);
        let trail = started(&dir, &ring, &AuditSettings::default());
        alice_on_the_record(&trail, &dir, &ring);
        trail.fail_next_made_for();
        let answered = trail.erase_subject_for(REQUEST, "local", "alice", &BTreeSet::new(), wait);
        let in_memory = trail.holds_naming("local", "alice", &BTreeSet::from([Realm(7)]), wait);
        let made = trail.erasure_made_for(REQUEST, 0, wait);
        // The erasure was made: erased again, nothing is left of alice.
        let again = trail.erase_subject("local", "alice", wait);
        assert!(trail.stop(wait), "the trail did not stop");
        drop(trail);
        let erased = records_of(&dir, &ring)
            .into_iter()
            .filter(|r| matches!(r.event, AuditEvent::Erased { .. }))
            .count();
        let on_disk = table_links_alice(&dir, &ring);
        let _ = std::fs::remove_dir_all(&dir);
        assert_eq!(
            answered,
            Err(ErasureUnconfirmed::Unconfirmed),
            "an erasure made whose record for its request could not be appended was not answered as unconfirmed"
        );
        assert_eq!(erased, 1, "the erasure's record of alice's pseudonym is not on the chain");
        assert_eq!(in_memory, Ok(Vec::new()), "the subject table in memory still links alice");
        assert!(!on_disk, "the subject table on disk still links alice");
        assert_eq!(made, Ok(false), "the chain records the erasure made for the request, though its record was refused");
        assert_eq!(again, Ok(0), "the erasure was not made: erasing alice again found her");
    }

    /// An erasure handed to a trail whose chain's file refuses every write
    /// is refused, naming the file's refusal, and erases nothing: no record
    /// of it, and the subject table, in memory and on disk, still links the
    /// subject. The trail answers it without running it, and the answer was
    /// taken for one it had not confirmed: the administrator was told the
    /// erasure may be done, though nothing was erased, and the reason was
    /// thrown away.
    #[test]
    fn an_erasure_handed_to_a_trail_whose_log_refuses_every_write_is_refused_by_name_and_erases_nothing() {
        let dir = std::env::temp_dir().join(format!("engram-trail-erasure-unwritable-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let ring = a_ring();
        let wait = Duration::from_secs(10);
        let trail = started(&dir, &ring, &AuditSettings::default());
        alice_on_the_record(&trail, &dir, &ring);
        // The disk refuses the next batch's fsync, and the chain's file
        // refuses every write after it.
        trail.fail_next_sync();
        assert_eq!(
            trail.durable(Realm(3), None, Some(2), AuditEvent::tls_refused(), wait),
            Err(AuditUnavailable),
            "the fixture: a record whose fsync failed was acknowledged"
        );
        let refused = trail.erase_subject("local", "alice", wait);
        let in_memory = trail.holds_naming("local", "alice", &BTreeSet::from([Realm(7)]), wait);
        // No beacon: the file takes none.
        trail.stop(wait);
        drop(trail);
        let erased = records_of(&dir, &ring)
            .into_iter()
            .filter(|r| matches!(r.event, AuditEvent::Erased { .. }))
            .count();
        let on_disk = table_links_alice(&dir, &ring);
        let noted = dir.join("audit").join(ERASURES_FILE).exists();
        let _ = std::fs::remove_dir_all(&dir);
        match refused {
            Err(ErasureUnconfirmed::Unwritable(why)) => assert!(
                why.contains("refuses every write") && why.contains("nothing was erased"),
                "refused, but not naming the log's refusal: {why}"
            ),
            other => panic!(
                "an erasure handed to a trail whose log refuses every write was answered {other:?}, not refused as \
                 erasing nothing, naming the log's refusal"
            ),
        }
        assert_eq!(erased, 0, "an erasure the trail refused is on the record");
        assert_eq!(in_memory, Ok(vec![Realm(7)]), "the subject table in memory no longer links alice");
        assert!(on_disk, "the subject table on disk no longer links alice");
        assert!(!noted, "a note of an erasure the trail refused was written");
    }

    /// An erasure whose own pass's sync fails is kept from the subject table
    /// on disk, and answered as one the trail did not confirm, naming the
    /// failure (L-1736): the table takes an erasure only once the chain's
    /// fsync makes its records durable, and until then the note stays, from
    /// which the next start finishes the erasure if its records reached the
    /// disk. The table on disk took it at once and the note went, so a disk
    /// that kept none of its records left the subject unlinked and no record
    /// of why; and the failure was thrown away.
    ///
    /// The disk refuses the pass's fsync — the one that makes the erasure's
    /// records durable, appended with the rest of the pass — and the chain's
    /// file every write after it; then it keeps none of the records the
    /// fsync did not make durable, as a disk that refused one may not. The
    /// next start finds none of the erasure's records to finish, so the
    /// table still links the subject, and an erasure made there is confirmed
    /// and recorded.
    #[test]
    fn an_erasure_whose_own_sync_fails_is_kept_from_the_table_on_disk_and_answered_naming_the_failure() {
        let dir = std::env::temp_dir().join(format!("engram-trail-erasure-unsynced-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let ring = a_ring();
        let settings = AuditSettings::default();
        let wait = Duration::from_secs(10);
        let erased_on_disk = || {
            records_of(&dir, &ring)
                .into_iter()
                .filter(|r| matches!(r.event, AuditEvent::Erased { .. }))
                .count()
        };
        let trail = started(&dir, &ring, &settings);
        alice_on_the_record(&trail, &dir, &ring);
        // The beacons as the disk holds them before the erasure.
        let beacons = dir.join("audit.beacons");
        let beaconed = std::fs::read(&beacons).expect("the beacons");
        // The disk refuses the fsync of the erasure's own pass.
        trail.fail_next_sync();
        let answer = trail.erase_subject("local", "alice", wait);
        // No beacon: the file takes none.
        trail.stop(wait);
        drop(trail);
        // The records the failed fsync did not make durable, lost: the chain
        // kept up to the erasure's first record, and the beacons as before.
        let wal = dir.join("audit/audit.wal");
        let scan = engram_log::Wal::scan_file(&wal).expect("the chain");
        let cipher = KeyRingCipher::new(Arc::clone(&ring), 0).expect("the audit key");
        let mut end = engram_log::WAL_HEADER_LEN as u64;
        for e in &scan.entries {
            if matches!(open_entry(&cipher, e).expect("open").event, AuditEvent::Erased { .. }) {
                break;
            }
            end += (8 + engram_log::HEADER_LEN + 4 + e.payload.len() + 32) as u64;
        }
        std::fs::OpenOptions::new()
            .write(true)
            .open(&wal)
            .and_then(|f| f.set_len(end))
            .expect("cut the chain");
        std::fs::write(&beacons, &beaconed).expect("the beacons as before the erasure");
        let lost = erased_on_disk() == 0;
        let linked = table_links_alice(&dir, &ring);
        let noted = dir.join("audit").join(ERASURES_FILE).exists();

        // The next start, and an erasure made there.
        let trail = started(&dir, &ring, &settings);
        let linked_at_start = table_links_alice(&dir, &ring);
        let again = trail.erase_subject("local", "alice", wait);
        assert!(trail.stop(wait), "the trail did not stop");
        drop(trail);
        let unlinked = !table_links_alice(&dir, &ring);
        let recorded = erased_on_disk();
        let _ = std::fs::remove_dir_all(&dir);

        assert!(lost, "the fixture: a record of the erasure is on the disk");
        assert!(
            linked,
            "the subject table on disk took the erasure though none of its records reached the disk: alice is \
             unlinked, and the trail has no record of why"
        );
        assert!(noted, "the note by which the next start finishes the erasure went, though its records were not durable");
        match answer {
            Err(ErasureUnconfirmed::Unsynced(why)) => {
                assert!(why.contains("injected: the disk refused an fsync"), "not confirmed, but not naming the failure: {why}")
            }
            other => panic!("an erasure whose own sync failed was answered {other:?}, not as unconfirmed naming the failure"),
        }
        assert!(linked_at_start, "the next start unlinked alice, though no record of her erasure reached the disk");
        assert!(matches!(again, Ok(n) if n > 0), "the erasure made at the next start was answered {again:?}");
        assert!(unlinked && recorded > 0, "the erasure at the next start left alice linked ({}) or unrecorded", !unlinked);
    }

    /// An erasure whose pass's sync was cut short before the chain's fsync,
    /// the chain's file still taking writes — its records appended, and not
    /// yet on the disk — is kept from the subject table on disk, its note
    /// staying, through every pass whose sync is cut short too, and reaches
    /// the table once an fsync of the chain reaches its records, its note
    /// going (L-1736). What was minted beside it does not wait with it: it
    /// reaches the table at once (L-1821). An erasure that unlinked nothing
    /// holds nothing back either: what its pass minted reaches the table at
    /// once, as it does while no erasure waits. It was held for every
    /// erasure, one that unlinked nothing among them, until a whole sync, a
    /// beacon included, succeeded.
    #[test]
    fn an_erasure_whose_sync_failed_with_the_chain_still_taking_writes_reaches_the_table_once_a_sync_succeeds() {
        let dir = std::env::temp_dir().join(format!("engram-trail-erasure-unsynced-again-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let ring = a_ring();
        let wait = Duration::from_secs(10);
        let note = dir.join("audit").join(ERASURES_FILE);
        // Polled: a table being written may not read, and is read again.
        let settled = |dir: &Path, ring: &Arc<KeyRing>, want: &[(&str, bool)]| {
            let deadline = std::time::Instant::now() + wait;
            while !want.iter().all(|(who, linked)| reads_linked(dir, ring, who).is_ok_and(|l| l == *linked))
                && std::time::Instant::now() < deadline
            {
                std::thread::sleep(Duration::from_millis(20));
            }
        };
        let linked = |dir: &Path, ring: &Arc<KeyRing>, who: &str| reads_linked(dir, ring, who).expect("the subject table on disk");
        let trail = started(&dir, &ring, &AuditSettings::default());
        alice_on_the_record(&trail, &dir, &ring);
        // Every sync cut short from here, the chain's file taking writes.
        trail.cut_syncs_short(true);
        // Carol's record and an erasure of nobody the trail holds, in one
        // pass: the trail stalls on carol's, and the erasure joins it.
        let paused = trail.pause();
        let carols = trail
            .ticketed(Realm(7), Some((Realm(7), "local", "carol")), Some(3), AuditEvent::tls_refused())
            .expect("the trail takes carol's record");
        let nobody = {
            let trail = trail.clone();
            std::thread::spawn(move || trail.erase_subject("local", "nobody", Duration::from_secs(10)))
        };
        std::thread::sleep(Duration::from_millis(500));
        drop(paused);
        let nobody = nobody.join().expect("the erasure of nobody");
        settled(&dir, &ring, &[("carol", true)]);
        let carol_at_once = linked(&dir, &ring, "carol");
        // Alice's erasure, and dave recorded after it, each pass's sync cut
        // short; and a pass more, cut short too.
        let answer = trail.erase_subject("local", "alice", wait);
        let daves = trail.durable(Realm(7), Some((Realm(7), "local", "dave")), Some(4), AuditEvent::tls_refused(), wait);
        std::thread::sleep(Duration::from_millis(1_500));
        let held = (linked(&dir, &ring, "alice"), note.exists(), linked(&dir, &ring, "dave"));
        // The syncs go through again: the next pass's write of the table
        // fsyncs the chain first.
        trail.cut_syncs_short(false);
        settled(&dir, &ring, &[("alice", false), ("dave", true)]);
        assert!(trail.stop(wait), "the trail did not stop");
        drop(trail);
        let written = (!linked(&dir, &ring, "alice"), !note.exists(), linked(&dir, &ring, "dave"));
        let records = records_of(&dir, &ring);
        let _ = std::fs::remove_dir_all(&dir);
        // Alice's own pseudonym, from her first record, and the erasures on
        // the chain that name it.
        let alices = records
            .iter()
            .find(|r| r.realm == Realm(7) && r.connection == Some(1))
            .and_then(|r| r.actor)
            .expect("the fixture: alice's record is not on the disk");
        let recorded = records
            .iter()
            .filter(|r| matches!(r.event, AuditEvent::Erased { pseudonym } if pseudonym == alices))
            .count();

        assert!(
            matches!(carols.recv_timeout(wait), Ok(Err(_))) && daves.is_err(),
            "the fixture: a record whose sync was cut short was acknowledged"
        );
        assert!(nobody.is_err(), "the fixture: an erasure in a pass whose sync was cut short was confirmed: {nobody:?}");
        assert!(
            carol_at_once,
            "an erasure that unlinked nothing kept what its pass minted from the subject table on disk, though no \
             record of it waits on the disk"
        );
        match answer {
            Err(ErasureUnconfirmed::Unsynced(why)) => assert!(
                why.contains("sync that was to make its records durable failed") && why.contains("injected: the sync was cut short"),
                "not naming the failure: {why}"
            ),
            other => panic!("an erasure whose sync was cut short was answered {other:?}, not as unconfirmed naming the failure"),
        }
        assert_eq!(
            held,
            (true, true, true),
            "while no fsync of the chain had reached its records, the subject table on disk took the erasure, or its \
             note went, or what was minted after it waited with it: (links alice, noted, links dave)"
        );
        assert_eq!(
            written,
            (true, true, true),
            "once an fsync of the chain reached its records, the subject table on disk did not take the erasure, or \
             its note stayed, or what was minted after it did not follow: (alice unlinked, note gone, links dave)"
        );
        assert_eq!(recorded, 1, "the erasure the table took is not on the record, naming alice's pseudonym, once");
    }

    /// An erasure made while the beacons cannot be published — its records
    /// on the disk, the chain's fsync having made them so, and unattested —
    /// reaches the subject table on disk at once, its note going, and so
    /// does every identity minted after it while the beacons are still out:
    /// a stop then, and a start once they are back, find the subject
    /// unlinked and a new identity's pseudonym resolving (L-1736). The table
    /// took nothing until a whole sync, its beacon included, succeeded, so
    /// for as long as the beacons were out nothing new reached it, a stop
    /// lost what had been minted, and the chain held records whose
    /// pseudonyms resolved to no one, with nothing on the record of why.
    #[test]
    fn an_erasure_made_while_the_beacons_are_out_reaches_the_table_at_once_and_so_does_what_is_minted_after_it() {
        let dir = std::env::temp_dir().join(format!("engram-trail-erasure-unattested-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let ring = a_ring();
        // Every sync publishes a beacon.
        let settings = AuditSettings {
            beacon_every: 1,
            ..AuditSettings::default()
        };
        let wait = Duration::from_secs(10);
        let note = dir.join("audit").join(ERASURES_FILE);
        let trail = started(&dir, &ring, &settings);
        alice_on_the_record(&trail, &dir, &ring);
        // The beacons cannot be published: a directory where their file is.
        let beacons = dir.join("audit.beacons");
        let beaconed = std::fs::read(&beacons).expect("the beacons");
        std::fs::remove_file(&beacons).expect("take the beacons away");
        std::fs::create_dir(&beacons).expect("block the beacons");
        let answer = trail.erase_subject("local", "alice", wait);
        // Answered once the pass has written the table.
        let at_once = (table_links_alice(&dir, &ring), note.exists());
        // Bob acts while the beacons are still out: his record is on the
        // disk, unattested, and his caller told it is not durable.
        let bobs = trail.durable(Realm(7), Some((Realm(7), "local", "bob")), Some(2), AuditEvent::tls_refused(), wait);
        // Stopped with them still out: the stop's beacon fails too.
        trail.stop(wait);
        drop(trail);
        std::fs::remove_dir(&beacons).expect("unblock the beacons");
        std::fs::write(&beacons, &beaconed).expect("the beacons as they were");
        let bob = records_of(&dir, &ring)
            .into_iter()
            .find(|r| r.realm == Realm(7) && r.connection == Some(2))
            .and_then(|r| r.actor);
        // The next start, from the table the stop left.
        let trail = started(&dir, &ring, &settings);
        assert!(trail.stop(wait), "the trail did not stop");
        drop(trail);
        let cipher = KeyRingCipher::new(Arc::clone(&ring), 0).expect("the audit key");
        let table = read_subject_table(&dir.join("audit"), &cipher).expect("the subject table on disk");
        let _ = std::fs::remove_dir_all(&dir);

        assert!(bobs.is_err(), "the fixture: a record the beacons did not attest was acknowledged");
        let bob = bob.expect("the fixture: bob's record is not on the disk");
        assert_eq!(
            table.resolve(bob),
            Some(("local", "bob")),
            "an identity minted after an erasure made while the beacons were out did not reach the subject table on \
             disk: its record is on the chain, and its pseudonym resolves to no one"
        );
        assert!(!table.acts_under(Realm(7), "local", "alice"), "the next start found alice linked");
        assert_eq!(
            at_once,
            (false, false),
            "an erasure whose records were on the disk was kept from the subject table on disk, or its note stayed, \
             while the beacons were out: (links alice, noted)"
        );
        match answer {
            Err(ErasureUnconfirmed::Unattested(why)) => assert!(
                why.contains("its records are on the disk")
                    && why.contains("no longer links the subject")
                    && why.contains("the sync that was to attest the records failed ("),
                "not confirmed, but not saying the records are on the disk and why they are unattested: {why}"
            ),
            other => panic!(
                "an erasure whose records were on the disk, unattested, was answered {other:?}, not as one made and \
                 unattested, naming the failure"
            ),
        }
    }

    /// An identity minted in the pass of an erasure that a latched sink holds
    /// back — the disk refusing the pass's fsync, and the chain's file every
    /// write after it — reaches the subject table on disk all the same, and
    /// resolves after the restart, while the erasure is kept from the table
    /// until a start finishes it from whatever of its records reached the
    /// disk (L-1821). The erasure held the whole table back until the
    /// chain's fsync reached its records, which a file that refuses every
    /// write never does: what was minted beside it waited for the restart and
    /// was lost there, though its records, written before the fsync failed,
    /// may have reached the disk, naming a pseudonym that resolved to no one.
    #[test]
    fn an_identity_minted_beside_an_erasure_a_latched_sink_holds_back_resolves_after_the_restart() {
        let dir = std::env::temp_dir().join(format!("engram-trail-erasure-latched-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let ring = a_ring();
        let settings = AuditSettings::default();
        let wait = Duration::from_secs(10);
        let trail = started(&dir, &ring, &settings);
        alice_on_the_record(&trail, &dir, &ring);
        // Bob's first record and alice's erasure in one pass, whose fsync the
        // disk refuses: the trail stalls on bob's, and the erasure joins it.
        let paused = trail.pause();
        trail.fail_next_sync();
        let bobs = trail
            .ticketed(Realm(7), Some((Realm(7), "local", "bob")), Some(2), AuditEvent::tls_refused())
            .expect("the trail takes bob's record");
        let erasure = {
            let trail = trail.clone();
            std::thread::spawn(move || trail.erase_subject("local", "alice", Duration::from_secs(10)))
        };
        std::thread::sleep(Duration::from_millis(500));
        drop(paused);
        let erasure = erasure.join().expect("the erasure");
        // Answered once its pass has written what it may of the table.
        let at_once = (reads_linked(&dir, &ring, "bob"), reads_linked(&dir, &ring, "alice"));
        trail.stop(wait);
        drop(trail);
        // The next start, which finishes the erasure from the note.
        let restarted = starting(&dir, &ring, &settings).map(|t| assert!(t.stop(wait), "the trail did not stop"));
        let after = reads_linked(&dir, &ring, "bob");
        let _ = std::fs::remove_dir_all(&dir);

        assert!(
            matches!(bobs.recv_timeout(wait), Ok(Err(_))),
            "the fixture: bob's record was acknowledged though its pass's fsync failed"
        );
        assert!(
            matches!(erasure, Err(ErasureUnconfirmed::Unsynced(_))),
            "the fixture: an erasure whose pass's fsync failed was answered {erasure:?}"
        );
        assert_eq!(
            at_once,
            (Ok(true), Ok(true)),
            "while a latched sink held the erasure back, bob, minted in its pass, did not reach the subject table on \
             disk, or the table took the erasure: (links bob, links alice)"
        );
        assert!(restarted.is_ok(), "the start after the latched sink was refused: {restarted:?}");
        assert_eq!(
            after,
            Ok(true),
            "after the restart bob, minted beside an erasure a latched sink held back, does not resolve: his records \
             name a pseudonym the subject table does not hold"
        );
    }

    /// A subject minted again after its erasure, while the erasure is kept
    /// from the subject table on disk because its records are not durable
    /// yet, is not written beside the entry the erasure unlinked: the table
    /// on disk would hold one identity twice, which a start refuses by name
    /// as bytes no build writes. What is minted beside it is written at once,
    /// and it is written once the erasure is, its old pseudonym resolving no
    /// longer and its new one resolving (L-1821).
    #[test]
    fn a_subject_minted_again_while_its_erasure_is_held_from_the_table_is_written_after_the_erasure() {
        let dir = std::env::temp_dir().join(format!("engram-trail-erasure-reminted-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let ring = a_ring();
        let settings = AuditSettings::default();
        let wait = Duration::from_secs(10);
        // Polled: a table being written may not read, and is read again.
        let settled = |want: &[(&str, bool)]| {
            let deadline = std::time::Instant::now() + wait;
            while !want.iter().all(|(who, linked)| reads_linked(&dir, &ring, who).is_ok_and(|l| l == *linked))
                && std::time::Instant::now() < deadline
            {
                std::thread::sleep(Duration::from_millis(20));
            }
        };
        let trail = started(&dir, &ring, &settings);
        alice_on_the_record(&trail, &dir, &ring);
        // Every sync cut short from here, the chain's file taking writes.
        trail.cut_syncs_short(true);
        let answer = trail.erase_subject("local", "alice", wait);
        // Alice acts again, minted afresh, and carol for the first time.
        let again = trail.durable(Realm(7), Some((Realm(7), "local", "alice")), Some(5), AuditEvent::tls_refused(), wait);
        let carols = trail.durable(Realm(7), Some((Realm(7), "local", "carol")), Some(6), AuditEvent::tls_refused(), wait);
        settled(&[("carol", true)]);
        let held = (reads_linked(&dir, &ring, "carol"), reads_linked(&dir, &ring, "alice"));
        // The syncs go through again: the next pass's write of the table.
        trail.cut_syncs_short(false);
        let note = dir.join("audit").join(ERASURES_FILE);
        let deadline = std::time::Instant::now() + wait;
        while note.exists() && std::time::Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(20));
        }
        assert!(trail.stop(wait), "the trail did not stop");
        drop(trail);
        let records = records_of(&dir, &ring);
        let restarted = starting(&dir, &ring, &settings).map(|t| assert!(t.stop(wait), "the trail did not stop"));
        let cipher = KeyRingCipher::new(Arc::clone(&ring), 0).expect("the audit key");
        let table = read_subject_table(&dir.join("audit"), &cipher);
        let _ = std::fs::remove_dir_all(&dir);
        let actor_of = |c: u64| records.iter().find(|r| r.realm == Realm(7) && r.connection == Some(c)).and_then(|r| r.actor);
        let (old, new) = (actor_of(1).expect("alice's first record"), actor_of(5).expect("alice's record after her erasure"));

        assert!(
            matches!(answer, Err(ErasureUnconfirmed::Unsynced(_))) && again.is_err() && carols.is_err(),
            "the fixture: a pass whose sync was cut short confirmed something: {answer:?}, {again:?}, {carols:?}"
        );
        assert_eq!(
            held,
            (Ok(true), Ok(true)),
            "while the erasure was held from the table, carol did not reach the subject table on disk, or the table \
             took the erasure, or it does not read: (links carol, links alice)"
        );
        assert!(restarted.is_ok(), "the start after alice was minted again was refused: {restarted:?}");
        let table = table.expect("the subject table on disk reads");
        assert_ne!(old, new, "the fixture: alice was not minted afresh after her erasure");
        assert_eq!(
            (table.resolve(old), table.resolve(new), table.acts_under(Realm(7), "local", "carol")),
            (None, Some(("local", "alice")), true),
            "once the erasure reached the table, it did not hold alice as minted afresh and carol, without her erased \
             pseudonym: (old, new, carol)"
        );
    }

    /// An exporter sends on only what the chain's file holds durably
    /// (L-1823): a record whose pass's sync was cut short before the chain's
    /// fsync, the file still taking writes, is exported once a sync makes it
    /// durable, and not before. Export was held back only while the file
    /// refused every write, so such a record went out to the collector while
    /// a crash could still take it from the chain: the collector would hold
    /// a record the trail did not, under a sequence number the next record
    /// would be given.
    #[test]
    fn an_exporter_sends_on_no_record_before_the_chain_holds_it_durably() {
        let dir = std::env::temp_dir().join(format!("engram-trail-export-durable-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("mkdir");
        let ring = a_ring();
        let exported = dir.join("export.jsonl");
        let settings = AuditSettings {
            export: vec![ExportTarget::Jsonl {
                path: Some(exported.clone()),
            }],
            ..AuditSettings::default()
        };
        let wait = Duration::from_secs(10);
        // Whether the export holds a record of connection `c`, polled until
        // it says `want` or the wait is over.
        let sent = |c: u64| {
            let c = c.to_string();
            std::fs::read_to_string(&exported).unwrap_or_default().lines().any(|l| {
                l.split("\"connection\":")
                    .nth(1)
                    .is_some_and(|rest| rest.split(|ch: char| !ch.is_ascii_digit()).next() == Some(c.as_str()))
            })
        };
        let settled = |c: u64, want: bool| {
            let deadline = std::time::Instant::now() + wait;
            while sent(c) != want && std::time::Instant::now() < deadline {
                std::thread::sleep(Duration::from_millis(20));
            }
            sent(c)
        };
        let trail = started(&dir, &ring, &settings);
        trail.durable(Realm(7), None, Some(1), AuditEvent::tls_refused(), wait).expect("the first record is durable");
        let first = settled(1, true);
        // Every sync cut short from here, the chain's file taking writes.
        trail.cut_syncs_short(true);
        let cut = trail.durable(Realm(7), None, Some(2), AuditEvent::tls_refused(), wait);
        // The passes after it, each of which exports.
        std::thread::sleep(Duration::from_millis(2_500));
        let early = sent(2);
        trail.cut_syncs_short(false);
        let after = trail.durable(Realm(7), None, Some(3), AuditEvent::tls_refused(), wait);
        let later = (settled(2, true), settled(3, true));
        assert!(trail.stop(wait), "the trail did not stop");
        drop(trail);
        let _ = std::fs::remove_dir_all(&dir);

        assert!(first, "the fixture: a durable record was never exported");
        assert!(cut.is_err(), "the fixture: a record whose sync was cut short was acknowledged");
        assert!(after.is_ok(), "the fixture: a record after the syncs went through again was refused: {after:?}");
        assert!(
            !early,
            "a record whose sync was cut short before the chain's fsync was exported before any sync made it durable"
        );
        assert_eq!(
            later,
            (true, true),
            "once a sync made them durable, the records were not exported: (the one cut short, the one after)"
        );
    }

    /// The numbers the corrections among `records` name, each with the realm it
    /// is filed under.
    fn corrected(records: &[AuditRecord]) -> Vec<(Realm, u64)> {
        let named = |r: &AuditRecord| match &r.event {
            AuditEvent::Privileged { op, target: Some(t) } if op == crate::unmade::CHANGE_NOT_MADE => {
                let n = t.0.strip_prefix("record ").and_then(|t| t.split(':').next()).and_then(|n| n.parse().ok());
                Some((r.realm, n.expect("a correction names a record")))
            }
            _ => None,
        };
        records.iter().filter_map(named).collect()
    }

    /// The number of the record of connection `c` among `records`.
    fn number_of(records: &[AuditRecord], c: u64) -> u64 {
        records.iter().position(|r| r.connection == Some(c)).expect("its record is on the chain") as u64
    }

    /// Whether `trail` lets an act go on that it is told of first.
    fn acts(trail: &AuditHandle, realm: Realm, c: u64, wait: Duration) -> bool {
        let event = AuditEvent::privileged("revoke sessions");
        crate::unmade::before_the_act(|| trail.durable(realm, None, Some(c), event, wait)).is_ok()
    }

    /// A CHANGE THE TRAIL REFUSED IS NOT LEFT STANDING AS MADE. Its record can be
    /// on the chain though its sync failed: behind it, once, stands that the
    /// change was not made, under its own realm. A record of what was done
    /// already has none, nor one whose caller went on.
    #[test]
    fn behind_each_change_the_trail_refused_stands_that_it_was_not_made() {
        let dir = std::env::temp_dir().join(format!("engram-trail-unmade-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("mkdir");
        let (ring, wait) = (a_ring(), Duration::from_secs(10));
        let trail = started(&dir, &ring, &AuditSettings::default());
        assert!(acts(&trail, Realm(7), 1, wait), "the fixture: a sound trail refused a change");
        trail.cut_syncs_short(true);
        let other = trail.clone();
        let told = std::thread::scope(|s| {
            let seven = s.spawn(|| acts(&trail, Realm(7), 2, wait));
            // As an administrative statement puts its change on the record.
            let eight = s.spawn(|| {
                let sink = crate::auth::TrailSink(Some(other));
                let event = AuditEvent::privileged("revoke sessions");
                crate::unmade::before_the_act(|| engram_bolt::AuditSink::record_durable(&sink, 3, Realm(8), None, event)).is_ok()
            });
            // Of what was done already.
            let done = s.spawn(|| trail.durable(Realm(7), None, Some(4), AuditEvent::tls_refused(), wait).is_ok());
            [seven, eight, done].map(|t| t.join().expect("told"))
        });
        // Passes in which the correction is appended, and synced no more than they were.
        std::thread::sleep(Duration::from_millis(2_500));
        trail.cut_syncs_short(false);
        let after = acts(&trail, Realm(7), 5, wait);
        assert!(trail.stop(wait), "the trail did not stop");
        drop(trail);
        let records = records_of(&dir, &ring);
        let _ = std::fs::remove_dir_all(&dir);

        assert_eq!(told, [false; 3], "the fixture: a record whose sync was cut short was acknowledged");
        assert!(after, "the fixture: a change after the syncs went through again was refused");
        let (seven, eight) = (number_of(&records, 2), number_of(&records, 3));
        let found = corrected(&records);
        let numbers: Vec<u64> = found.iter().map(|(_, n)| *n).collect();
        for n in [seven, eight] {
            let times = numbers.iter().filter(|m| **m == n).count();
            assert_eq!(times, 1, "a change the trail refused stands on it as made: record {n}, corrected {found:?}");
        }
        assert_eq!(numbers.len(), 2, "a record of what was done, or of a change that was made, is called unmade: {found:?}");
        assert!(
            found.contains(&(Realm(7), seven)) && found.contains(&(Realm(8), eight)),
            "a realm is told of another realm's record: {found:?}"
        );
        for n in [seven, eight] {
            let at = records.iter().position(|r| corrected(std::slice::from_ref(r)).iter().any(|(_, m)| *m == n));
            assert!(at.is_some_and(|at| at as u64 > n), "a correction stands before its record");
        }
    }

    /// A CHANGE THAT WENT ON WITHOUT ITS RECORD, as `fail_open` lets it, was
    /// made: nothing says that it was not.
    #[test]
    fn a_change_that_went_on_under_fail_open_is_not_called_unmade() {
        let dir = std::env::temp_dir().join(format!("engram-trail-unmade-open-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("mkdir");
        let (ring, wait) = (a_ring(), Duration::from_secs(10));
        let settings = AuditSettings {
            full_policy: FullPolicy::FailOpen,
            ..AuditSettings::default()
        };
        let trail = started(&dir, &ring, &settings);
        trail.cut_syncs_short(true);
        let went_on = acts(&trail, Realm(7), 2, wait);
        trail.cut_syncs_short(false);
        std::thread::sleep(Duration::from_millis(1_500));
        assert!(trail.stop(wait), "the trail did not stop");
        drop(trail);
        let records = records_of(&dir, &ring);
        let _ = std::fs::remove_dir_all(&dir);
        assert!(went_on, "the fixture: fail_open refused");
        assert_eq!(corrected(&records), [], "a change that was made is called unmade");
    }

    /// ONE THAT CAME TOO LATE is made durable after its caller gave up: it is
    /// corrected as one that failed.
    #[test]
    fn a_change_whose_record_came_too_late_is_called_unmade() {
        let dir = std::env::temp_dir().join(format!("engram-trail-unmade-late-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("mkdir");
        let (ring, wait) = (a_ring(), Duration::from_secs(20));
        let trail = started(&dir, &ring, &AuditSettings::default());
        trail.delay_syncs(|_| Duration::from_millis(2_000));
        let late = acts(&trail, Realm(7), 2, Duration::from_millis(200));
        trail.delay_syncs(|_| Duration::ZERO);
        let after = acts(&trail, Realm(7), 3, wait);
        std::thread::sleep(Duration::from_millis(1_500));
        assert!(trail.stop(wait), "the trail did not stop");
        drop(trail);
        let records = records_of(&dir, &ring);
        let _ = std::fs::remove_dir_all(&dir);
        assert!(!late && after, "the fixture: (the late one, the one after): {:?}", (late, after));
        assert_eq!(
            corrected(&records),
            [(Realm(7), number_of(&records, 2))],
            "a change whose caller gave up waiting stands on the trail as made"
        );
    }

    /// A BEACON THAT CANNOT BE PUBLISHED refuses records the disk holds already:
    /// the same. A legal hold it refuses STAYS, as its record says, and a release
    /// it refuses is not one.
    #[test]
    fn a_change_refused_for_its_beacon_is_called_unmade_and_a_hold_stays() {
        let dir = std::env::temp_dir().join(format!("engram-trail-unmade-beacon-{}", std::process::id()));
        let (down, wait) = (Arc::new(AtomicBool::new(false)), Duration::from_secs(10));
        let cipher: Arc<dyn AuditCipher> = Arc::new(KeyRingCipher::new(a_ring(), 0).expect("the audit key"));
        let beacons = Box::new(Flaky {
            inner: MemoryBeacons::default(),
            down: Arc::clone(&down),
        });
        let policy = FullPolicy::FailClosed;
        let (trail, _, _, _) = served_beaconed(&dir, policy, BEACON_INTERVAL_MS, Arc::default(), Arc::clone(&cipher), beacons, 1);
        assert!(acts(&trail, Realm(7), 1, wait), "the fixture: a sound trail refused a change");
        down.store(true, Ordering::SeqCst);
        let changed = acts(&trail, Realm(7), 2, wait);
        let held = trail.legal_hold(Realm(7), true, wait).is_ok();
        let lifted = trail.legal_hold(Realm(7), false, wait).is_ok();
        down.store(false, Ordering::SeqCst);
        std::thread::sleep(Duration::from_millis(1_500));
        assert!(trail.stop(wait), "the trail did not stop");
        drop(trail);
        let (_, entries, _) = engram_log::Wal::open_anchored(&dir.join("audit.wal")).expect("read the chain");
        let records: Vec<AuditRecord> = entries.iter().map(|e| open_entry(cipher.as_ref(), e).expect("open")).collect();
        let _ = std::fs::remove_dir_all(&dir);

        assert_eq!((changed, held, lifted), (false, false, false), "the fixture: one was confirmed with no beacon");
        let of_hold = |want: bool| {
            let at = records.iter().position(|r| matches!(r.event, AuditEvent::LegalHold { on, .. } if on == want));
            at.expect("the hold's record is on the chain") as u64
        };
        let found = corrected(&records);
        assert!(
            found.contains(&(Realm(7), number_of(&records, 2))),
            "a change refused for want of a beacon stands on the trail as made: {found:?}"
        );
        assert!(found.contains(&(SYSTEM_REALM, of_hold(false))), "a hold the trail still keeps to stands as lifted: {found:?}");
        assert!(!found.contains(&(SYSTEM_REALM, of_hold(true))), "a hold that stands is called unmade: {found:?}");
        assert_eq!(found.len(), 2, "one more was called unmade, or one of them twice: {found:?}");
    }

    /// AN OPERATOR'S COMMAND, whose trail no server writes, corrects its own.
    #[test]
    fn a_command_whose_record_is_refused_corrects_it() {
        let dir = std::env::temp_dir().join(format!("engram-trail-unmade-command-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("mkdir");
        let cipher: Arc<dyn AuditCipher> = Arc::new(KeyRingCipher::new(a_ring(), 0).expect("the audit key"));
        let beacons = Box::new(Flaky {
            inner: MemoryBeacons::default(),
            down: Arc::default(),
        });
        let down = Arc::clone(&beacons.down);
        let rng: Arc<dyn KeyRng> = Arc::new(SystemKeyRng::new());
        let log = AuditLog::open(&dir.join("audit.wal"), Arc::clone(&cipher), rng, Retention::default(), beacons, 100);
        let mut trail = CommandTrail {
            log: log.expect("a new chain"),
        };
        trail.record_before(AuditEvent::privileged("revoke sessions")).expect("the fixture: a sound trail refused");
        down.store(true, Ordering::SeqCst);
        let at = trail.log.len();
        let refused = trail.record_before(AuditEvent::privileged("revoke sessions"));
        drop(trail);
        let (_, entries, _) = engram_log::Wal::open_anchored(&dir.join("audit.wal")).expect("read the chain");
        let records: Vec<AuditRecord> = entries.iter().map(|e| open_entry(cipher.as_ref(), e).expect("open")).collect();
        let _ = std::fs::remove_dir_all(&dir);
        assert!(refused.is_err(), "the fixture: a record with no beacon was confirmed");
        assert_eq!(corrected(&records), [(SYSTEM_REALM, at)], "a command's refused record stands as done");
    }

    /// A start that finds an erasure to finish, and cannot write the subject
    /// table without its subject, refuses to start, naming the table, and
    /// keeps the note for the next start, which finishes it. Started, the
    /// trail would say the subject was erased while the table on disk linked
    /// it to its records.
    #[test]
    fn a_start_that_cannot_write_the_table_to_finish_an_erasure_refuses_naming_it_and_keeps_the_note() {
        let dir = std::env::temp_dir().join(format!("engram-trail-erasure-unfinished-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let ring = a_ring();
        let settings = AuditSettings::default();
        let wait = Duration::from_secs(10);
        let trail = started(&dir, &ring, &settings);
        alice_on_the_record(&trail, &dir, &ring);
        // A segment is written again through a file beside it, which a
        // directory in its place keeps from being made: the erasure's
        // records reach the disk, and the table does not.
        let blocked = block_the_segments(&dir);
        assert_eq!(
            trail.erase_subject("local", "alice", wait),
            Err(ErasureUnconfirmed::Unconfirmed),
            "the fixture: an erasure the table on disk does not hold was confirmed"
        );
        assert!(trail.stop(wait), "the trail did not stop");
        drop(trail);
        let note = dir.join("audit").join(ERASURES_FILE);
        assert!(note.exists(), "the fixture: the erasure left no note");

        // The next start, the table still blocked.
        let refused = starting(&dir, &ring, &settings).map(|t| assert!(t.stop(wait), "the trail did not stop"));
        let kept = note.exists();
        let linked = table_links_alice(&dir, &ring);
        // And the one after, unblocked.
        unblock(&blocked);
        let finished = starting(&dir, &ring, &settings).map(|t| assert!(t.stop(wait), "the trail did not stop"));
        let unlinked = !table_links_alice(&dir, &ring);
        let gone = !note.exists();
        let _ = std::fs::remove_dir_all(&dir);
        match refused {
            Err(why) => assert!(why.contains("audit subject table") && why.contains("could not be written"), "refused, but not naming the table: {why}"),
            Ok(()) => panic!("a start that could not write the subject table to finish an erasure started"),
        }
        assert!(kept, "the refused start did not keep the note for the next");
        assert!(linked, "the fixture: the refused start wrote the table");
        assert!(finished.is_ok(), "the start after it did not finish the erasure: {finished:?}");
        assert!(unlinked && gone, "the start after it left alice linked ({}) or the note on disk ({})", !unlinked, !gone);
    }

    /// A start whose note of erasures to finish does not open under the
    /// audit key refuses to start, naming the note: it is no note this
    /// server wrote, and which records it names is not known.
    #[test]
    fn a_start_whose_note_of_erasures_does_not_open_under_the_audit_key_refuses_naming_it() {
        let dir = std::env::temp_dir().join(format!("engram-trail-erasure-forged-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let ring = a_ring();
        let settings = AuditSettings::default();
        let trail = started(&dir, &ring, &settings);
        assert!(trail.stop(Duration::from_secs(10)), "the trail did not stop");
        drop(trail);
        let note = dir.join("audit").join(ERASURES_FILE);
        std::fs::write(&note, 7u64.to_be_bytes()).expect("a note sealed under no key");
        let refused = starting(&dir, &ring, &settings).map(|t| assert!(t.stop(Duration::from_secs(10)), "the trail did not stop"));
        let kept = note.exists();
        let _ = std::fs::remove_dir_all(&dir);
        match refused {
            Err(why) => assert!(
                why.contains(ERASURES_FILE) && why.contains("does not open under the audit key"),
                "refused, but not naming the note: {why}"
            ),
            Ok(()) => panic!("a start whose note of erasures does not open under the audit key started"),
        }
        assert!(kept, "the refused start deleted the note");
    }

    /// An approved erasure that a crash cuts short anywhere among its records
    /// — after some of them reached the chain's file and before the rest did,
    /// the pass's sync not yet run — is never settled after the restart while
    /// its subject is still linked (L-1706). A chain that holds the record
    /// that the erasure was made for its request holds every record of the
    /// erasure, which the start finishes; one that does not holds no such
    /// record, and the approval after the restart erases what is left. The
    /// record that it was made for the request went first, so a chain cut
    /// after it held no record of the erasure: the start finished nothing,
    /// the approval found the record and settled the request, and the subject
    /// table still linked the subject, though the trail said the erasure was
    /// made.
    #[test]
    fn an_approved_erasure_a_crash_cuts_short_is_never_settled_after_the_restart_while_its_subject_is_linked() {
        const REQUEST: &str = "r-000000000001";
        let dir = std::env::temp_dir().join(format!("engram-trail-erasure-made-for-cut-{}", std::process::id()));
        let whole = std::env::temp_dir().join(format!("engram-trail-erasure-made-for-whole-{}", std::process::id()));
        for d in [&dir, &whole] {
            let _ = std::fs::remove_dir_all(d);
        }
        let ring = a_ring();
        let settings = AuditSettings::default();
        let wait = Duration::from_secs(10);
        let realms = [Realm(7), Realm(8)];
        // The realms the subject table on disk links alice in, or why it
        // could not be read, as it may not be while a trail writes it.
        let reading = |dir: &Path| -> Result<Vec<Realm>, String> {
            let cipher = KeyRingCipher::new(Arc::clone(&ring), 0).expect("the audit key");
            let table = read_subject_table(&dir.join("audit"), &cipher)?;
            Ok(realms.into_iter().filter(|r| table.acts_under(*r, "local", "alice")).collect())
        };
        let linked = |dir: &Path| reading(dir).expect("the subject table on disk");
        let trail = started(&dir, &ring, &settings);
        // Alice on the record in two realms, so the erasure unlinks two
        // pseudonyms, and in the subject table on disk.
        for r in realms {
            trail
                .durable(r, Some((r, "local", "alice")), Some(1), AuditEvent::tls_refused(), wait)
                .expect("alice is on the record");
        }
        let deadline = std::time::Instant::now() + wait;
        while !reading(&dir).is_ok_and(|l| l.len() == realms.len()) && std::time::Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(20));
        }
        assert_eq!(linked(&dir), realms, "the fixture: alice never reached the subject table on disk in both realms");
        // The beacons as a crash before the pass's sync leaves them, and the
        // subject table on disk as it leaves it: written after the records,
        // so not written.
        let beacons = dir.join("audit.beacons");
        let beaconed = std::fs::read(&beacons).expect("the beacons");
        let blocked = block_the_segments(&dir);
        assert_eq!(
            trail.erase_subject_for(REQUEST, "local", "alice", &BTreeSet::new(), wait),
            Err(ErasureUnconfirmed::Unconfirmed),
            "the fixture: an erasure the table on disk does not hold was confirmed"
        );
        assert!(trail.stop(wait), "the trail did not stop");
        drop(trail);
        unblock(&blocked);
        assert!(dir.join("audit").join(ERASURES_FILE).exists(), "the fixture: the erasure left no note");

        // The chain the pass wrote, and where each of its records ends in the
        // file.
        let wal = dir.join("audit/audit.wal");
        let scan = engram_log::Wal::scan_file(&wal).expect("the chain");
        let ends: Vec<u64> = scan
            .entries
            .iter()
            .scan(engram_log::WAL_HEADER_LEN as u64, |end, e| {
                *end += (8 + engram_log::HEADER_LEN + 4 + e.payload.len() + 32) as u64;
                Some(*end)
            })
            .collect();
        assert_eq!(ends.last(), Some(&scan.end), "the fixture: where the chain's records end in its file");
        let cipher = KeyRingCipher::new(Arc::clone(&ring), 0).expect("the audit key");
        let erasure: Vec<(usize, bool)> = scan
            .entries
            .iter()
            .enumerate()
            .filter_map(|(i, e)| match open_entry(&cipher, e).expect("open").event {
                AuditEvent::Erased { .. } => Some((i, false)),
                AuditEvent::Privileged { op, target: Some(t) } if op == engram_audit::ERASURE_MADE_FOR && t.0 == REQUEST => {
                    Some((i, true))
                }
                _ => None,
            })
            .collect();
        assert_eq!(
            erasure.iter().filter(|(_, made_for)| !made_for).count(),
            realms.len(),
            "the fixture: the erasure did not record alice's two pseudonyms' erasure: {erasure:?}"
        );
        assert_eq!(erasure.iter().filter(|(_, made_for)| *made_for).count(), 1, "the fixture: {erasure:?}");
        let (first, last) = (erasure[0].0, erasure[erasure.len() - 1].0);
        assert_eq!(last - first + 1, erasure.len(), "the fixture: the erasure's records are not together: {erasure:?}");
        copied(&dir, &whole);

        // Each cut: the chain kept up to it, then a start, then the approval
        // after the restart, which settles the request when the trail says
        // its erasure was made and erases otherwise.
        let mut cuts = Vec::new();
        for kept in first..=last + 1 {
            let _ = std::fs::remove_dir_all(&dir);
            copied(&whole, &dir);
            let at = if kept == 0 { engram_log::WAL_HEADER_LEN as u64 } else { ends[kept - 1] };
            std::fs::OpenOptions::new().write(true).open(&wal).and_then(|f| f.set_len(at)).expect("cut the chain");
            std::fs::write(&beacons, &beaconed).expect("the beacons as before the erasure");
            let trail = started(&dir, &ring, &settings);
            let made = trail.erasure_made_for(REQUEST, 0, wait).expect("the trail answers");
            let at_start = linked(&dir);
            if !made {
                trail
                    .erase_subject_for(REQUEST, "local", "alice", &BTreeSet::new(), wait)
                    .expect("the approval after the restart erases");
            }
            let after = linked(&dir);
            assert!(trail.stop(wait), "the trail did not stop");
            drop(trail);
            cuts.push((kept - first, made, at_start, after));
        }
        for d in [&dir, &whole] {
            let _ = std::fs::remove_dir_all(d);
        }
        for (kept, made, at_start, after) in &cuts {
            assert!(
                !made || at_start.is_empty(),
                "cut after {kept} of the erasure's {} records: the trail says the erasure was made for the request, \
                 and the subject table still links alice in {at_start:?}",
                erasure.len()
            );
            assert!(after.is_empty(), "cut after {kept} of the erasure's records: the approval after the restart left alice linked in {after:?}");
        }
        assert!(cuts.last().is_some_and(|(_, made, _, _)| *made), "the control: the whole erasure is not found made: {cuts:?}");
    }

    /// An approved erasure a crash cuts short anywhere — before any of its
    /// records reached the chain's file, among them, or after them and
    /// before the record that it was made for its request — is made in full
    /// by the next start and recorded made for its request (L-1798): the note
    /// in the trail's directory carries each approved erasure's request and
    /// subject, sealed under the audit key, so the start erases the subject
    /// wherever it is still linked and then appends that record, and an
    /// approval after the restart settles the request erasing nothing. The
    /// start finished only what the Erased records on the disk named, which
    /// name pseudonyms alone, and left the request pending: approved again, it
    /// erased what was left and whatever the subject was recorded under since
    /// the restart.
    #[test]
    fn an_approved_erasure_a_crash_cuts_short_is_made_in_full_by_the_next_start_and_recorded_for_its_request() {
        const REQUEST: &str = "r-000000000002";
        let dir = std::env::temp_dir().join(format!("engram-trail-erasure-noted-cut-{}", std::process::id()));
        let whole = std::env::temp_dir().join(format!("engram-trail-erasure-noted-whole-{}", std::process::id()));
        for d in [&dir, &whole] {
            let _ = std::fs::remove_dir_all(d);
        }
        let ring = a_ring();
        let settings = AuditSettings::default();
        let wait = Duration::from_secs(10);
        let realms = [Realm(7), Realm(8)];
        let reading = |dir: &Path| -> Result<Vec<Realm>, String> {
            let cipher = KeyRingCipher::new(Arc::clone(&ring), 0).expect("the audit key");
            let table = read_subject_table(&dir.join("audit"), &cipher)?;
            Ok(realms.into_iter().filter(|r| table.acts_under(*r, "local", "alice")).collect())
        };
        let linked = |dir: &Path| reading(dir).expect("the subject table on disk");
        let trail = started(&dir, &ring, &settings);
        for r in realms {
            trail
                .durable(r, Some((r, "local", "alice")), Some(1), AuditEvent::tls_refused(), wait)
                .expect("alice is on the record");
        }
        let deadline = std::time::Instant::now() + wait;
        while !reading(&dir).is_ok_and(|l| l.len() == realms.len()) && std::time::Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(20));
        }
        assert_eq!(linked(&dir), realms, "the fixture: alice never reached the subject table on disk in both realms");
        let beacons = dir.join("audit.beacons");
        let beaconed = std::fs::read(&beacons).expect("the beacons");
        let before = std::fs::metadata(dir.join("audit/audit.wal")).expect("the chain").len();
        let blocked = block_the_segments(&dir);
        assert_eq!(
            trail.erase_subject_for(REQUEST, "local", "alice", &BTreeSet::new(), wait),
            Err(ErasureUnconfirmed::Unconfirmed),
            "the fixture: an erasure the table on disk does not hold was confirmed"
        );
        assert!(trail.stop(wait), "the trail did not stop");
        drop(trail);
        unblock(&blocked);
        assert!(dir.join("audit").join(ERASURES_FILE).exists(), "the fixture: the erasure left no note");
        let wal = dir.join("audit/audit.wal");
        let scan = engram_log::Wal::scan_file(&wal).expect("the chain");
        let ends: Vec<u64> = scan
            .entries
            .iter()
            .scan(engram_log::WAL_HEADER_LEN as u64, |end, e| {
                *end += (8 + engram_log::HEADER_LEN + 4 + e.payload.len() + 32) as u64;
                Some(*end)
            })
            .collect();
        let cipher = KeyRingCipher::new(Arc::clone(&ring), 0).expect("the audit key");
        let erasure: Vec<usize> = scan
            .entries
            .iter()
            .enumerate()
            .filter(|(_, e)| match open_entry(&cipher, e).expect("open").event {
                AuditEvent::Erased { .. } => true,
                AuditEvent::Privileged { op, target: Some(t) } => op == engram_audit::ERASURE_MADE_FOR && t.0 == REQUEST,
                _ => false,
            })
            .map(|(i, _)| i)
            .collect();
        assert_eq!(erasure.len(), realms.len() + 1, "the fixture: the erasure's records: {erasure:?}");
        let (first, last) = (erasure[0], erasure[erasure.len() - 1]);
        copied(&dir, &whole);
        // Each cut: the chain kept up to it — none of the erasure's records,
        // some of them, all but its record for the request — then a start.
        let mut cuts = Vec::new();
        for kept in first..=last {
            let _ = std::fs::remove_dir_all(&dir);
            copied(&whole, &dir);
            let at = if kept == 0 { before } else { ends[kept - 1] };
            std::fs::OpenOptions::new().write(true).open(&wal).and_then(|f| f.set_len(at)).expect("cut the chain");
            std::fs::write(&beacons, &beaconed).expect("the beacons as before the erasure");
            let trail = started(&dir, &ring, &settings);
            let made = trail.erasure_made_for(REQUEST, 0, wait).expect("the trail answers");
            let at_start = linked(&dir);
            let noted = dir.join("audit").join(ERASURES_FILE).exists();
            assert!(trail.stop(wait), "the trail did not stop");
            drop(trail);
            cuts.push((kept - first, made, at_start, noted));
        }
        for d in [&dir, &whole] {
            let _ = std::fs::remove_dir_all(d);
        }
        for (kept, made, at_start, noted) in &cuts {
            assert!(
                *made && at_start.is_empty(),
                "cut after {kept} of the erasure's {} records: the start did not make the approved erasure in full and \
                 record it made for its request (made: {made}, alice still linked in {at_start:?})",
                erasure.len()
            );
            assert!(!noted, "cut after {kept} of the erasure's records: the note outlived the start that finished it");
        }
    }

    /// Every file under `from`, copied to the same place under `to`, which is
    /// made: a trail's directory as a crash left it, for each start to begin
    /// from afresh.
    fn copied(from: &Path, to: &Path) {
        std::fs::create_dir_all(to).expect("make the copy");
        for entry in std::fs::read_dir(from).expect("read the directory") {
            let entry = entry.expect("an entry");
            let (source, copy) = (entry.path(), to.join(entry.file_name()));
            if entry.file_type().expect("its type").is_dir() {
                copied(&source, &copy);
            } else {
                std::fs::copy(&source, &copy).expect("copy a file");
            }
        }
    }

    /// A stop of the database cuts short a scheduled tenant-key rotation's
    /// wait for its record, and the schedule begins no other rotation once
    /// the database is stopping (the owner's decision of 2026-10-17, made
    /// for thousands of tenants): with the trail stalled and many realms
    /// due, each rotation's record would hold the stop for ten seconds more.
    #[test]
    fn a_stop_cuts_a_scheduled_rotations_wait_for_its_record_short_and_begins_no_other() {
        const DUE: u32 = 5;
        let dir = std::env::temp_dir().join(format!("engram-trail-scheduled-rotation-stop-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let ring = a_ring();
        let trail = started(&dir, &ring, &AuditSettings::default());
        // Tenants' keys on a ring of their own, each due at the schedule's
        // first check.
        let tenants = a_ring();
        let firsts: Vec<(Realm, engram_crypto::KeyEpoch)> = (0..DUE)
            .map(|i| {
                let realm = Realm(20 + i);
                let made = tenants.provision(realm, crate::unix_ms().saturating_sub(60_000)).expect("a tenant's key");
                (realm, made.epoch)
            })
            .collect();
        let rotated = || firsts.iter().filter(|(r, e)| tenants.current_epoch(*r).ok() != Some(*e)).count();
        let ctl = crate::control::Control::new();
        let (took, left, made) = {
            // Stalled for good: no rotation's record is taken.
            let _stalled = trail.pause();
            crate::at_rest::spawn_rotation_on(&ctl, Arc::clone(&tenants), None, 1, 0, Duration::from_secs(3_600), Some(trail.clone()));
            let deadline = std::time::Instant::now() + Duration::from_secs(10);
            while rotated() == 0 && std::time::Instant::now() < deadline {
                std::thread::sleep(Duration::from_millis(10));
            }
            assert_eq!(rotated(), 1, "the fixture: the schedule did not rotate one key and wait for its record");
            let at = std::time::Instant::now();
            ctl.stop();
            let left = ctl.join(Duration::from_secs(5));
            (at.elapsed(), left, rotated())
        };
        assert!(trail.stop(Duration::from_secs(10)), "the trail did not stop");
        let _ = std::fs::remove_dir_all(&dir);
        assert!(left.is_empty(), "a stop waited {took:?} for a scheduled rotation's record, and left {left:?} running");
        assert!(
            made < DUE as usize,
            "the schedule rotated {made} of the {DUE} keys due, going on after the database was asked to stop"
        );
    }

    /// A stop of the database cuts short a scheduled rotation of the
    /// keystore's root's wait for its record, as it cuts a tenant key's short
    /// (the owner's decision of 2026-10-17): with the trail stalled, the
    /// record held the stop for ten seconds.
    #[test]
    fn a_stop_cuts_a_scheduled_root_rotations_wait_for_its_record_short() {
        use engram_keystore::{CreateOptions, Keystore, UnlockSource};
        let dir = std::env::temp_dir().join(format!("engram-trail-root-rotation-stop-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("mkdir");
        let ring = a_ring();
        let trail = started(&dir, &ring, &AuditSettings::default());
        // A keystore whose root rotates, as `[keys] root_rotation_days`
        // serves with, its schedule's clock started long ago: due at the
        // first check.
        let rng: Arc<dyn KeyRng> = Arc::new(SystemKeyRng::new());
        let keystore = dir.join("keystore");
        let (ks, _) = Keystore::create(&keystore, &UnlockSource::File(dir.join("unlock")), None, rng.as_ref(), CreateOptions::default())
            .expect("a keystore");
        let custodian = Arc::new(ks.into_rotating_custodian(Arc::clone(&rng)));
        let roots = Arc::new(KeyRing::new(
            Arc::clone(&custodian) as Arc<dyn engram_crypto::Custodian>,
            Arc::new(MemoryKeyTable::new()) as Arc<dyn KeyTable>,
            rng,
            KeyRingConfig::default(),
        ));
        crate::at_rest::stamp_root_rotation(&keystore, 0).expect("the schedule's clock");
        let first = custodian.root_epochs();
        let ctl = crate::control::Control::new();
        let (took, left) = {
            // Stalled for good: the rotation's record is not taken.
            let _stalled = trail.pause();
            crate::at_rest::spawn_root_rotation_on(&ctl, roots, keystore.clone(), 1, Duration::from_secs(3_600), Some(trail.clone()));
            let deadline = std::time::Instant::now() + Duration::from_secs(10);
            while custodian.root_epochs() == first && std::time::Instant::now() < deadline {
                std::thread::sleep(Duration::from_millis(10));
            }
            assert_ne!(custodian.root_epochs(), first, "the fixture: the schedule did not rotate the root");
            let at = std::time::Instant::now();
            ctl.stop();
            let left = ctl.join(Duration::from_secs(5));
            (at.elapsed(), left)
        };
        assert!(trail.stop(Duration::from_secs(10)), "the trail did not stop");
        drop(custodian);
        let _ = std::fs::remove_dir_all(&dir);
        assert!(left.is_empty(), "a stop waited {took:?} for a scheduled root rotation's record, and left {left:?} running");
    }

    /// A record its caller waits for finds room in a channel lazy events
    /// have filled: they take only part of it, the rest kept for records a
    /// caller waits on. A pass takes the whole channel, and a flood refilled
    /// every slot a pass freed before a waited record's next try, so its
    /// wait grew with the flood and the host's load, past the two seconds an
    /// administrative statement waits.
    #[test]
    fn a_waited_record_finds_room_in_a_channel_lazy_events_have_filled() {
        let dir = std::env::temp_dir().join(format!("engram-trail-lazy-room-{}", std::process::id()));
        let (trail, _, _, _) = served(&dir, FullPolicy::FailClosed, BEACON_INTERVAL_MS);
        let ticket = {
            let _stalled = trail.pause();
            // Lazy events until the trail drops one: the channel holds all
            // of them it takes.
            let mut offered = 0u64;
            while lock(&trail.losses).dropped == 0 {
                trail.lazy(Realm(3), Some(offered), AuditEvent::session_opened(false));
                offered += 1;
                assert!(offered < 100_000, "the stalled trail took every lazy event offered");
            }
            trail.ticketed(Realm(3), None, Some(0), AuditEvent::privileged("TRACE"))
        };
        let ticket = ticket.unwrap_or_else(|_| panic!("a record its caller waits for found no room in a channel lazy events filled"));
        assert!(
            matches!(ticket.recv_timeout(Duration::from_secs(10)), Ok(Ok(_))),
            "the waited record was not made durable once the trail ran"
        );
        assert!(trail.stop(Duration::from_secs(10)), "the trail did not stop");
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// The lazy events' part of the channel counts every record nobody
    /// waits for in it, whether or not the trail shared its channel out when
    /// the record was offered (L-1540): lazy events offered while it takes
    /// each record on its own — the arm M28's cost is measured against
    /// ([`AuditHandle::aggregate`]) — and still queued when it shares again
    /// hold their places, and those offered after are held to what is left.
    /// Counted only while it shared, and given back by any record nobody
    /// waits for as the trail took it off, the part let the events offered
    /// after the switch fill it again behind those already queued, past half
    /// the channel.
    #[test]
    fn lazy_events_queued_across_a_switch_of_the_shares_hold_no_more_than_their_part() {
        let dir = std::env::temp_dir().join(format!("engram-trail-lazy-switch-{}", std::process::id()));
        let (trail, _, _, _) = served(&dir, FullPolicy::FailClosed, BEACON_INTERVAL_MS);
        let part = trail.lazy_room.room.load(Ordering::Relaxed);
        // Fewer than the part, so the events offered after the switch find
        // room left.
        let before = part / 2;
        let (ticket, queued) = {
            let _stalled = trail.pause();
            // A record its caller waits for, first in the channel: the
            // trail's thread takes at most it off before it waits on the
            // pause, so the channel keeps every lazy event offered after it.
            let ticket = trail.ticketed(Realm(3), None, Some(0), AuditEvent::privileged("TRACE"));
            trail.aggregate(false);
            for i in 0..before {
                trail.lazy(Realm(3), Some(i as u64), AuditEvent::session_opened(false));
            }
            trail.aggregate(true);
            let dropped = lock(&trail.losses).dropped;
            let mut after = 0usize;
            while lock(&trail.losses).dropped == dropped {
                trail.lazy(Realm(3), Some(1_000 + after as u64), AuditEvent::session_opened(false));
                after += 1;
                assert!(after < 100_000, "the stalled trail took every lazy event offered");
            }
            // The last one offered was dropped.
            (ticket, before + after - 1)
        };
        let ticket = ticket.unwrap_or_else(|_| panic!("the waited record found no room"));
        assert!(
            matches!(ticket.recv_timeout(Duration::from_secs(10)), Ok(Ok(_))),
            "the waited record was not made durable once the trail ran"
        );
        assert!(trail.stop(Duration::from_secs(10)), "the trail did not stop");
        let _ = std::fs::remove_dir_all(&dir);
        assert!(
            queued <= part,
            "lazy events queued across a switch of the shares held {queued} places of the channel, past their part of {part}"
        );
        assert_eq!(
            trail.lazy_room.held.load(Ordering::Relaxed),
            0,
            "a place is still held once the trail has taken every lazy event"
        );
    }

    /// A RECORD REFUSED AT ITS SHARE IS COUNTED BY THE SHARE THAT REFUSED IT
    /// (ledger L-2134). Under a loaded server 213 of about 549 lazy
    /// events were dropped at a share, `audit_share_refused` and
    /// `audit_lazy_dropped` alike, with one realm carrying the whole load,
    /// and nothing said whether a tenant's realm, the system realm or the
    /// unauthenticated share had refused them. With the trail stalled, lazy
    /// events of a tenant's realm, of the system realm and of one
    /// unauthenticated peer are offered until each share refuses one, and
    /// each refusal moves its own share's count.
    #[test]
    fn a_record_refused_at_its_share_is_counted_by_the_share_that_refused_it() {
        let dir = std::env::temp_dir().join(format!("engram-trail-refused-by-share-{}", std::process::id()));
        let (trail, _, _, _) = served(&dir, FullPolicy::FailClosed, BEACON_INTERVAL_MS);
        let peer = AuditShare::Unauthenticated(SourceGroup(1), engram_bolt::SourcePeer(7));
        for (share, realm, by, what) in [
            (AuditShare::Realm(Realm(3)), Realm(3), &counters::SHARE_REFUSED_REALM, "a tenant's realm"),
            (
                AuditShare::Realm(engram_authz::model::SYSTEM_REALM),
                engram_authz::model::SYSTEM_REALM,
                &counters::SHARE_REFUSED_SYSTEM,
                "the system realm",
            ),
            (peer, engram_authz::model::SYSTEM_REALM, &counters::SHARE_REFUSED_UNAUTHENTICATED, "an unauthenticated peer"),
        ] {
            let _stalled = trail.pause();
            let (total, before) = (counters::SHARE_REFUSED.load(Ordering::Relaxed), by.load(Ordering::Relaxed));
            let mut offered = 0u64;
            while by.load(Ordering::Relaxed) == before {
                trail.lazy_charged(share, realm, Some(offered), AuditEvent::session_opened(false));
                offered += 1;
                assert!(
                    offered < 20_000,
                    "{what}: none of {offered} lazy events offered was counted refused at its share, {} refused at \
                     a share in all",
                    counters::SHARE_REFUSED.load(Ordering::Relaxed) - total
                );
            }
            assert!(counters::SHARE_REFUSED.load(Ordering::Relaxed) > total, "{what}: the refusal was not counted");
        }
        assert!(trail.stop(Duration::from_secs(10)), "the trail did not stop");
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A key record the ring tells while the trail takes each record on its
    /// own ([`AuditHandle::aggregate`] off) holds its place in the lazy
    /// events' part as a lazy event does (L-1540): held aside for the trail's
    /// next pass and still there when the trail shares its channel again, it
    /// leaves the lazy events offered after the switch only what is left of
    /// the part. Holding none, it gave back a place it never took as the
    /// trail took it off, and the lazy events after the switch filled the
    /// whole part beside it.
    #[test]
    fn key_records_told_across_a_switch_of_the_shares_hold_their_places_in_the_lazy_events_part() {
        let dir = std::env::temp_dir().join(format!("engram-trail-keys-switch-{}", std::process::id()));
        let (trail, _, _, _) = served(&dir, FullPolicy::FailClosed, BEACON_INTERVAL_MS);
        let part = trail.lazy_room.room.load(Ordering::Relaxed);
        // Fewer than make a wake, so each is held aside; fewer than the part,
        // so the lazy events offered after the switch find room left.
        let keys = (part / 2).min(trail.lazy_room.wake_at - 1);
        assert!(keys > 0, "the control: room for a key record held aside");
        let listener = KeysOnTheTrail {
            tx: Arc::downgrade(&trail.tx),
            shares: Arc::clone(&trail.shares),
            lazy_room: Arc::clone(&trail.lazy_room),
            repeats: Arc::clone(&trail.repeats),
            losses: Arc::clone(&trail.losses),
        };
        let id = engram_crypto::KeyId::new(Realm(16), engram_crypto::KeyEpoch(1));
        let (ticket, queued) = {
            let _stalled = trail.pause();
            // A record its caller waits for, first in the channel: the
            // trail's thread takes at most it off before it waits on the
            // pause, and its pass takes what is held aside only after.
            let ticket = trail.ticketed(Realm(3), None, Some(0), AuditEvent::privileged("TRACE"));
            trail.aggregate(false);
            for _ in 0..keys {
                assert!(listener.told(KeyEvent::Unwrapped(id)), "the trail took the key record");
            }
            assert_eq!(lock(&trail.lazy_room.aside).records.len(), keys, "the control: every key record is held aside");
            trail.aggregate(true);
            let dropped = lock(&trail.losses).dropped;
            let mut after = 0usize;
            while lock(&trail.losses).dropped == dropped {
                trail.lazy(Realm(3), Some(after as u64), AuditEvent::session_opened(false));
                after += 1;
                assert!(after < 100_000, "the stalled trail took every lazy event offered");
            }
            // The last one offered was dropped.
            (ticket, after - 1)
        };
        let ticket = ticket.unwrap_or_else(|_| panic!("the waited record found no room"));
        assert!(
            matches!(ticket.recv_timeout(Duration::from_secs(10)), Ok(Ok(_))),
            "the waited record was not made durable once the trail ran"
        );
        assert!(trail.stop(Duration::from_secs(10)), "the trail did not stop");
        let _ = std::fs::remove_dir_all(&dir);
        assert!(
            queued + keys <= part,
            "{keys} key records told before a switch of the shares and {queued} lazy events offered after it held \
             {} places of the channel, past the lazy events' part of {part}",
            queued + keys
        );
        assert_eq!(
            trail.lazy_room.held.load(Ordering::Relaxed),
            0,
            "a place is still held once the trail has taken every key record and lazy event"
        );
    }

    // ─── What telling the trail of a key miss costs (L-1136) ───────────────

    /// One miss of a realm's generation key on `ring`, as key-cache churn
    /// past `max_resident` makes one inside a statement: evicted, and asked
    /// for again, which unwraps it and tells the ring's listener. Its
    /// nanoseconds.
    fn a_miss(ring: &KeyRing, id: engram_crypto::KeyId) -> u128 {
        ring.evict(id.realm);
        let t = std::time::Instant::now();
        std::hint::black_box(ring.key(id).expect("unwrapped"));
        t.elapsed().as_nanos()
    }

    /// What telling the trail of a key miss adds to the miss (L-1136), as
    /// one same-binary A/B. A server's key ring tells its trail of each key
    /// it unwraps ([`KeysOnTheTrail`]), on the thread that missed — under
    /// key-cache churn, inside a statement. Two rings built alike: one told
    /// to no trail, and one told to a trail [`start`] started, as the server's
    /// boot starts one — its channel, its shares, its thread taking passes
    /// and syncing each — in three arms ([`AuditHandle::tell_key_records`]):
    /// each record **sent** on the channel, waking the trail's thread when it
    /// waits, as the listener did; each **held aside** for the trail's next
    /// pass as the words it names, waking nothing but once in
    /// [`KEY_RECORDS_A_WAKE`], as it does ([`LazyRoom::hold_aside`]); and each
    /// made into its whole message on the missing thread and **held aside
    /// whole**, as it was before the record was made compact
    /// ([`KeyArm::Eager`]).
    ///
    /// Every record told is delivered: the queue holds a million, so neither
    /// the lazy events' room nor the realm's share drops one, and the run
    /// fails if the trail dropped one or wrote fewer than were told. (Its
    /// first form ran under the default queue, which dropped about 96% of
    /// the records back to back and 63-73% at 20 µs apart before the clock
    /// read, the allocation and the send: what it timed there was mostly a
    /// refusal.)
    ///
    /// What it showed (2026-10-17, every record delivered). Back to back and
    /// 20 µs apart the trail is mid-pass when a record is told, and no wake
    /// is paid: sending added 186-242 ns a miss and holding aside 174-284 ns,
    /// the two within each other's ranges, on Windows and on Linux (WSL).
    /// 2 ms apart the trail has synced and waits by the next miss: sent, 0.57
    /// to 0.98 of its passes a miss, each a wake and a sync; held aside, 0.015
    /// of them. On Windows sending added 4,477 and 5,527 ns a miss there, and
    /// holding aside 849 and 1,145 (with no wake at all, and with one in 64);
    /// telling alone, sending cost 6,663 ns a record and holding aside 3,088.
    /// On Linux the wake is not what a sparse miss pays: sending added
    /// 1,941 ns and holding aside 2,354, their ranges overlapping, and telling
    /// alone cost 5,221 and 5,247 ns in one run, 1,291 and 1,956 in another,
    /// most of it before the send (`what_telling_the_trail_costs_on_its_own`).
    ///
    /// Three shapes: misses back to back; misses with 20 µs of other work
    /// between them, as a statement's would be; and misses 2 ms apart, as
    /// statements' would be when each misses once — then the trail has
    /// written its pass and waits again by the next miss. 4,000 misses a
    /// round in each, seven rounds, the arms rotating which goes first.
    /// Medians of the rounds with their ranges, ns per miss; only the miss is
    /// timed. Run with `cargo test --release -p engram-server --lib --
    /// --ignored --nocapture what_telling_the_trail_of_a_key_miss_costs`
    /// (`ENGRAM_MEASURE_SHAPE` = `back`, `apart` or `sparse` runs one shape,
    /// and `ENGRAM_MEASURE_ARM` the arms it names, of `none`, `sent`, `aside`
    /// and `eager`, comma-separated: one for a profile of it, `eager,aside`
    /// for the compact record against what it replaced;
    /// `ENGRAM_MEASURE_MISSES` sets the misses a round, and
    /// `ENGRAM_MEASURE_QUEUE` another queue — the default's, 4,096, for what
    /// each arm drops at the realm's share under it, which is reported
    /// rather than refused).
    #[test]
    #[ignore]
    fn what_telling_the_trail_of_a_key_miss_costs() {
        const ROUNDS: usize = 7;
        let misses: usize = std::env::var("ENGRAM_MEASURE_MISSES")
            .ok()
            .and_then(|s| s.parse().ok())
            .filter(|n| *n > 0)
            .unwrap_or(4_000);
        let dir = std::env::temp_dir().join(format!("engram-trail-key-miss-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let silent = a_ring();
        let heard = a_ring();
        let queue: Option<usize> = std::env::var("ENGRAM_MEASURE_QUEUE").ok().and_then(|s| s.parse().ok());
        let settings = AuditSettings { queue: queue.unwrap_or(1 << 20), ..AuditSettings::default() };
        let trail = started(&dir, &heard, &settings);
        let realm = Realm(11);
        let silent_id = silent.provision(realm, crate::unix_ms()).expect("a key");
        let heard_id = heard.provision(realm, crate::unix_ms()).expect("a key");
        let between = |apart: Duration| {
            let t = std::time::Instant::now();
            while t.elapsed() < apart {
                std::hint::spin_loop();
            }
        };
        let per_miss = |ring: &KeyRing, id: engram_crypto::KeyId, apart: Duration, misses: usize| -> f64 {
            let mut total = 0u128;
            for _ in 0..misses {
                total += a_miss(ring, id);
                between(apart);
            }
            total as f64 / misses as f64
        };
        let names = [
            "no listener",
            "the trail, each record sent",
            "the trail, each record held aside",
            "the trail, each message made and held aside whole",
        ];
        // One shape alone, or the arms named, for a profile of one.
        let only = std::env::var("ENGRAM_MEASURE_SHAPE").ok();
        let arms_run = arms_named(&["none", "sent", "aside", "eager"]);
        let told_as = [None, Some(KeyArm::Sent), Some(KeyArm::Aside), Some(KeyArm::Eager)];
        let shapes = [
            ("back to back", "back", Duration::ZERO),
            ("20 us apart", "apart", Duration::from_micros(20)),
            ("2 ms apart", "sparse", Duration::from_millis(2)),
        ];
        let shapes = shapes.iter().filter(|(_, key, _)| only.as_deref().is_none_or(|o| o == *key));
        // What the trail did with the records told: its passes, each one
        // sync and, for a pass the channel woke, a wake of its thread; the
        // records it wrote; and those it dropped.
        let load = |c: &std::sync::atomic::AtomicU64| c.load(std::sync::atomic::Ordering::Relaxed);
        let seen = || {
            (
                load(&super::counters::BATCHES),
                load(&super::counters::RECORDS),
                load(&super::counters::LAZY_DROPPED),
            )
        };
        for &(shape, _, apart) in shapes {
            let mut times: [Vec<f64>; 4] = Default::default();
            // The trail's passes while each arm ran, and the records dropped.
            let mut passes = [0u64; 4];
            let mut drops = [0u64; 4];
            let (_, r0, d0) = seen();
            for round in 0..ROUNDS {
                for k in 0..arms_run.len() {
                    let a = arms_run[(k + round) % arms_run.len()];
                    let (b, _, d) = seen();
                    times[a].push(match told_as[a] {
                        None => per_miss(&silent, silent_id, apart, misses),
                        Some(arm) => {
                            trail.tell_key_records(arm);
                            let t = per_miss(&heard, heard_id, apart, misses);
                            trail.tell_key_records(KeyArm::Aside);
                            t
                        }
                    });
                    let (b1, _, d1) = seen();
                    passes[a] += b1 - b;
                    drops[a] += d1 - d;
                }
            }
            // Everything told is taken by the time a record after it is
            // durable; that record is not counted.
            trail
                .durable(Realm(3), None, Some(1), AuditEvent::tls_refused(), Duration::from_secs(10))
                .expect("a record after the misses");
            let (_, r1, d1) = seen();
            let told = ROUNDS * misses * arms_run.iter().filter(|a| **a > 0).count();
            let (written, dropped) = ((r1 - r0).saturating_sub(1), d1 - d0);
            eprintln!("[L-1136] {shape}: of {told} key records told, the trail wrote {written} and dropped {dropped}");
            if queue.is_none() {
                assert_eq!(dropped, 0, "{shape}: the trail dropped key records, so this times refusals");
                assert!(written >= told as u64, "{shape}: the trail wrote {written} of the {told} records told");
            }
            let mut medians = [0f64; 4];
            for &a in &arms_run {
                times[a].sort_by(f64::total_cmp);
                medians[a] = times[a][ROUNDS / 2];
                let per = if a == 0 {
                    String::new()
                } else {
                    format!(
                        "; {} passes of the trail, {:.3} a miss; {} dropped",
                        passes[a],
                        passes[a] as f64 / (ROUNDS * misses) as f64,
                        drops[a]
                    )
                };
                eprintln!(
                    "[L-1136] {shape}, {}: {:.0} ns per miss ({:.0}-{:.0}), rounds {:?}{per}",
                    names[a],
                    times[a][ROUNDS / 2],
                    times[a][0],
                    times[a][ROUNDS - 1],
                    times[a].iter().map(|t| t.round() as u64).collect::<Vec<_>>()
                );
            }
            if arms_run.contains(&0) {
                for &a in arms_run.iter().filter(|a| **a > 0) {
                    eprintln!(
                        "[L-1136] {shape}: {} adds {:+.0} ns ({:+.0}%) to a miss",
                        names[a],
                        medians[a] - medians[0],
                        (medians[a] - medians[0]) / medians[0] * 100.0
                    );
                }
            }
        }
        assert!(trail.stop(Duration::from_secs(10)), "the trail did not stop");
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// What each step of a telling took, summed over the records of a
    /// round: a clock read at each step it reaches ([`TellSteps`]).
    struct StepsTimed {
        /// When the telling, or its last step, was.
        last: std::time::Instant,
        /// Nanoseconds to each step from the one before, by
        /// [`TellStep::ALL`]'s order.
        ns: [u128; TellStep::ALL.len()],
        /// How many tellings reached each.
        reached: [u64; TellStep::ALL.len()],
    }

    impl TellSteps for StepsTimed {
        fn reached(&mut self, step: TellStep) {
            let now = std::time::Instant::now();
            // The steps are declared in `ALL`'s order.
            let i = step as usize;
            self.ns[i] += now.duration_since(self.last).as_nanos();
            self.reached[i] += 1;
            self.last = now;
        }
    }

    /// A key record held aside reaches the steps of its telling in the order
    /// [`TellStep::ALL`] lists them, each at the index the measurement below
    /// files it under (L-1136): the server's telling and the timed one are
    /// one telling. Held aside as the words it names, it makes no event; in
    /// the arm that is measured against ([`KeyArm::Eager`]) its event is
    /// made on the telling thread, and the whole message is held aside.
    #[test]
    fn a_key_record_held_aside_reaches_the_steps_of_its_telling_in_order() {
        struct Seen(Vec<TellStep>);
        impl TellSteps for Seen {
            fn reached(&mut self, step: TellStep) {
                self.0.push(step);
            }
        }
        for (i, step) in TellStep::ALL.iter().enumerate() {
            assert_eq!(*step as usize, i, "{step:?} is filed under another step's index");
        }
        let dir = std::env::temp_dir().join(format!("engram-trail-told-steps-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let ring = a_ring();
        let trail = started(&dir, &ring, &AuditSettings::default());
        let listener = KeysOnTheTrail {
            tx: Arc::downgrade(&trail.tx),
            shares: Arc::clone(&trail.shares),
            lazy_room: Arc::clone(&trail.lazy_room),
            repeats: Arc::clone(&trail.repeats),
            losses: Arc::clone(&trail.losses),
        };
        let id = engram_crypto::KeyId::new(Realm(17), engram_crypto::KeyEpoch(1));
        let aggregating = trail.repeats.aggregating.load(std::sync::atomic::Ordering::Relaxed);
        for arm in [KeyArm::Aside, KeyArm::Eager] {
            trail.tell_key_records(arm);
            let mut seen = Seen(Vec::new());
            assert!(listener.told_with(KeyEvent::Unwrapped(id), &mut seen), "{arm:?}: the trail took the record");
            let want: Vec<TellStep> = TellStep::ALL
                .iter()
                .copied()
                .filter(|s| *s != TellStep::Sent && (aggregating || !matches!(s, TellStep::Roomed | TellStep::Shared)))
                .filter(|s| arm == KeyArm::Eager || *s != TellStep::Evented)
                .collect();
            assert_eq!(seen.0, want, "{arm:?}: a record held aside, the trail's shares {}", if aggregating { "on" } else { "off" });
        }
        trail.tell_key_records(KeyArm::Aside);
        {
            let aside = lock(&trail.lazy_room.aside);
            assert_eq!(aside.records.len(), 1, "the record is held aside as the words it names");
            assert_eq!(aside.messages.len(), 1, "and the eager arm's whole message beside it");
        }
        assert!(trail.stop(Duration::from_secs(10)), "the trail did not stop");
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A key record is held aside as the few words it names — its op, the
    /// key, the realm it is filed under, the connection, the time and the
    /// share it holds — and the trail's pass makes the message it writes from
    /// them (L-1136). Timed on the benchmark machine, making the event's string and
    /// moving the whole message into the aside were a third of a record's
    /// telling, on the statement's thread. Taken by the pass, the record is
    /// on the chain as it was told.
    #[test]
    fn a_key_record_is_held_aside_as_what_it_names_and_written_as_it_was_told() {
        let dir = std::env::temp_dir().join(format!("engram-trail-key-compact-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let ring = a_ring();
        let trail = started(&dir, &ring, &AuditSettings::default());
        let listener = KeysOnTheTrail {
            tx: Arc::downgrade(&trail.tx),
            shares: Arc::clone(&trail.shares),
            lazy_room: Arc::clone(&trail.lazy_room),
            repeats: Arc::clone(&trail.repeats),
            losses: Arc::clone(&trail.losses),
        };
        let realm = Realm(18);
        let id = engram_crypto::KeyId::namespace(realm, engram_key::Namespace(3));
        let before = crate::unix_ms();
        {
            let _on = OnConnection::enter(Some(41));
            assert!(listener.told(KeyEvent::Unwrapped(id)), "the trail took the record");
        }
        let after = crate::unix_ms();
        {
            let aside = lock(&trail.lazy_room.aside);
            assert_eq!(aside.records.len(), 1, "the record is held aside");
            let held = std::mem::size_of_val(&aside.records[0]);
            let whole = std::mem::size_of::<Msg>();
            assert!(
                held * 2 <= whole,
                "a key record held aside takes {held} bytes, the message the trail writes ({whole} bytes) made on the \
                 teller's thread, not the words it names"
            );
        }
        trail
            .durable(Realm(3), None, Some(1), AuditEvent::tls_refused(), Duration::from_secs(10))
            .expect("a record after it");
        assert!(trail.stop(Duration::from_secs(10)), "the trail did not stop");
        let records = records_of(&dir, &ring);
        let _ = std::fs::remove_dir_all(&dir);
        let told: Vec<&AuditRecord> = records
            .iter()
            .filter(|r| matches!(&r.event, AuditEvent::Key { key_realm, .. } if *key_realm == realm))
            .collect();
        assert_eq!(told.len(), 1, "the key record is on the chain once: {told:?}");
        let r = told[0];
        assert!(
            matches!(
                &r.event,
                AuditEvent::Key { op, namespace, column_key: None, reference: None, values_deleted: None, epoch, .. }
                    if op == "unwrap" && *namespace == Some(engram_key::Namespace(3)) && *epoch == id.epoch.0
            ),
            "written as it was told: {:?}",
            r.event
        );
        assert_eq!(r.realm, realm, "filed under the key's realm");
        assert_eq!(r.connection, Some(41), "naming the connection whose turn caused it");
        assert!(before <= r.at_ms && r.at_ms <= after, "at the time it was told: {} not in {before}..={after}", r.at_ms);
    }

    /// What telling the trail of one key record costs on its own, in each of
    /// the arms of [`what_telling_the_trail_of_a_key_miss_costs`] (L-1136):
    /// the listener the ring tells, called directly, so the unwrap's own time
    /// and its variance are not in the figure. Misses 2 ms apart by default
    /// (`ENGRAM_MEASURE_APART_US` sets another spacing, in microseconds),
    /// `ENGRAM_MEASURE_MISSES` a round, seven rounds, the arms rotating which
    /// goes first. `ENGRAM_MEASURE_ARM` runs the arms it names, of `sent`,
    /// `aside` and `eager`, comma-separated; every one by default.
    ///
    /// The arms: each record **sent** on the channel; each **held aside** as
    /// the words it names, its message made by the trail's thread, as every
    /// trail holds it ([`KeyRecord`]); and each made into its whole message
    /// on the telling thread and held aside whole, as every trail held it
    /// before the record was made compact (**eager**, [`KeyArm::Eager`]).
    /// The compact record's one validating same-binary A/B is
    /// `ENGRAM_MEASURE_ARM=eager,aside`: the design against what it
    /// replaced, in one binary and one run.
    ///
    /// Then, for each of the two held-aside arms run, where its time goes:
    /// seven more rounds of the same tellings, each step of each marked by a
    /// clock read ([`KeysOnTheTrail::told_with`]): the channel's upgrade, the
    /// realm and share chosen, the lazy room's compare-and-swap, the share's
    /// lock and map, the wall clock, the connection, the event made (the
    /// eager arm's alone), the record or message assembled, the aside's lock
    /// and the record moved in, and the send a wake makes. Each step's
    /// medians of the rounds, ns a record that reached it, beside the telling
    /// timed whole in the same rounds and the cost of the clock read each
    /// mark adds.
    ///
    /// What it showed on the benchmark machine (2026-10-21, a build of that day's
    /// tree, before the record held aside was made compact: its production
    /// arm, which the eager arm now is): 362 ns a record (336-396); with the
    /// marks, holding the record aside 156 ns (the aside's lock and the move
    /// of a whole message), making its event's string 81, the clock 74 and
    /// the share's lock 68, each with a 31 ns mark; the wake 5,380 ns, for
    /// one record in 38. A figure from another build is not the design's
    /// comparison: the A/B above is. Run with `cargo test --release -p
    /// engram-server --lib -- --ignored --nocapture
    /// what_telling_the_trail_costs_on_its_own`.
    #[test]
    #[ignore]
    fn what_telling_the_trail_costs_on_its_own() {
        const ROUNDS: usize = 7;
        let env = |k: &str, d: usize| std::env::var(k).ok().and_then(|s| s.parse().ok()).filter(|n| *n > 0).unwrap_or(d);
        let misses = env("ENGRAM_MEASURE_MISSES", 4_000);
        let apart = Duration::from_micros(env("ENGRAM_MEASURE_APART_US", 2_000) as u64);
        let arms = [KeyArm::Sent, KeyArm::Aside, KeyArm::Eager];
        let names = ["each record sent", "each record held aside", "each message made and held aside whole"];
        let arms_run = arms_named(&["sent", "aside", "eager"]);
        let dir = std::env::temp_dir().join(format!("engram-trail-told-alone-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let ring = a_ring();
        let settings = AuditSettings { queue: 1 << 20, ..AuditSettings::default() };
        let trail = started(&dir, &ring, &settings);
        let listener = KeysOnTheTrail {
            tx: Arc::downgrade(&trail.tx),
            shares: Arc::clone(&trail.shares),
            lazy_room: Arc::clone(&trail.lazy_room),
            repeats: Arc::clone(&trail.repeats),
            losses: Arc::clone(&trail.losses),
        };
        let id = engram_crypto::KeyId::new(Realm(16), engram_crypto::KeyEpoch(1));
        let wait = || {
            let s = std::time::Instant::now();
            while s.elapsed() < apart {
                std::hint::spin_loop();
            }
        };
        let load = |c: &std::sync::atomic::AtomicU64| c.load(std::sync::atomic::Ordering::Relaxed);
        let (r0, d0) = (load(&super::counters::RECORDS), load(&super::counters::LAZY_DROPPED));
        let mut times: [Vec<f64>; 3] = Default::default();
        let mut passes = [0u64; 3];
        for round in 0..ROUNDS {
            for k in 0..arms_run.len() {
                let a = arms_run[(k + round) % arms_run.len()];
                trail.tell_key_records(arms[a]);
                let b = load(&super::counters::BATCHES);
                let mut total = 0u128;
                for _ in 0..misses {
                    let t = std::time::Instant::now();
                    assert!(listener.told(KeyEvent::Unwrapped(id)), "the trail took the record");
                    total += t.elapsed().as_nanos();
                    wait();
                }
                passes[a] += load(&super::counters::BATCHES) - b;
                times[a].push(total as f64 / misses as f64);
            }
        }
        trail.tell_key_records(KeyArm::Aside);
        trail
            .durable(Realm(3), None, Some(1), AuditEvent::tls_refused(), Duration::from_secs(10))
            .expect("a record after the records");
        // Every arm's records reach the trail, so no arm times a refusal.
        let told = (ROUNDS * misses * arms_run.len()) as u64;
        let (written, dropped) =
            ((load(&super::counters::RECORDS) - r0).saturating_sub(1), load(&super::counters::LAZY_DROPPED) - d0);
        eprintln!("[L-1136] told on its own: of {told} key records told, the trail wrote {written} and dropped {dropped}");
        assert_eq!(dropped, 0, "the trail dropped key records, so this times refusals");
        assert!(written >= told, "the trail wrote {written} of the {told} records told");
        for &a in &arms_run {
            times[a].sort_by(f64::total_cmp);
            eprintln!(
                "[L-1136] told on its own, {} us apart, {}: {:.0} ns a record ({:.0}-{:.0}), rounds {:?}; {} passes of \
                 the trail, {:.3} a record",
                apart.as_micros(),
                names[a],
                times[a][ROUNDS / 2],
                times[a][0],
                times[a][ROUNDS - 1],
                times[a].iter().map(|t| t.round() as u64).collect::<Vec<_>>(),
                passes[a],
                passes[a] as f64 / (ROUNDS * misses) as f64
            );
        }
        if arms_run.contains(&1) && arms_run.contains(&2) {
            let (compact, eager) = (times[1][ROUNDS / 2], times[2][ROUNDS / 2]);
            eprintln!(
                "[L-1136] told on its own, {} us apart: the record held aside as the words it names, {:+.0} ns \
                 ({:+.0}%) against the whole message made and held aside",
                apart.as_micros(),
                compact - eager,
                (compact - eager) / eager * 100.0
            );
        }
        // What one mark adds: a clock read and the step's bookkeeping, timed
        // back to back.
        let mut marks = StepsTimed {
            last: std::time::Instant::now(),
            ns: [0; TellStep::ALL.len()],
            reached: [0; TellStep::ALL.len()],
        };
        let calibrate = 100_000u32;
        let t = std::time::Instant::now();
        for _ in 0..calibrate {
            marks.reached(TellStep::Upgraded);
        }
        let per_mark = t.elapsed().as_nanos() as f64 / f64::from(calibrate);
        for &a in arms_run.iter().filter(|a| **a > 0) {
            trail.tell_key_records(arms[a]);
            let mut steps: Vec<[f64; TellStep::ALL.len()]> = Vec::new();
            let mut whole: Vec<f64> = Vec::new();
            let mut reached = [0u64; TellStep::ALL.len()];
            for _ in 0..ROUNDS {
                let mut timed = StepsTimed {
                    last: std::time::Instant::now(),
                    ns: [0; TellStep::ALL.len()],
                    reached: [0; TellStep::ALL.len()],
                };
                let mut total = 0u128;
                for _ in 0..misses {
                    let t = std::time::Instant::now();
                    timed.last = t;
                    assert!(listener.told_with(KeyEvent::Unwrapped(id), &mut timed), "the trail took the record");
                    total += t.elapsed().as_nanos();
                    wait();
                }
                whole.push(total as f64 / misses as f64);
                let mut round = [0f64; TellStep::ALL.len()];
                for (i, slot) in round.iter_mut().enumerate() {
                    reached[i] += timed.reached[i];
                    if timed.reached[i] > 0 {
                        *slot = timed.ns[i] as f64 / timed.reached[i] as f64;
                    }
                }
                steps.push(round);
            }
            trail.tell_key_records(KeyArm::Aside);
            trail
                .durable(Realm(3), None, Some(1), AuditEvent::tls_refused(), Duration::from_secs(10))
                .expect("a record after the timed records");
            whole.sort_by(f64::total_cmp);
            eprintln!(
                "[L-1136] {}, step by step, {} us apart: {:.0} ns a record timed whole ({:.0}-{:.0}) with its marks; \
                 each mark adds about {per_mark:.0} ns, in the step it ends",
                names[a],
                apart.as_micros(),
                whole[ROUNDS / 2],
                whole[0],
                whole[ROUNDS - 1]
            );
            for (i, step) in TellStep::ALL.iter().enumerate() {
                if reached[i] == 0 {
                    continue;
                }
                let mut ns: Vec<f64> = steps.iter().map(|r| r[i]).collect();
                ns.sort_by(f64::total_cmp);
                eprintln!(
                    "[L-1136] {}, {step:?}: {:.0} ns ({:.0}-{:.0}), reached by {} of {} records",
                    names[a],
                    ns[ROUNDS / 2],
                    ns[0],
                    ns[ROUNDS - 1],
                    reached[i],
                    ROUNDS * misses
                );
            }
        }
        assert!(trail.stop(Duration::from_secs(10)), "the trail did not stop");
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// The arms a measurement runs, by index into `keys`: those
    /// `ENGRAM_MEASURE_ARM` names, comma-separated, or every one. A name it
    /// does not know is refused, so a mistyped arm runs nothing rather than
    /// something else.
    fn arms_named(keys: &[&str]) -> Vec<usize> {
        let Ok(named) = std::env::var("ENGRAM_MEASURE_ARM") else {
            return (0..keys.len()).collect();
        };
        let mut run: Vec<usize> = named
            .split(',')
            .map(str::trim)
            .filter(|n| !n.is_empty())
            .map(|n| {
                keys.iter()
                    .position(|k| *k == n)
                    .unwrap_or_else(|| panic!("ENGRAM_MEASURE_ARM names `{n}`, not one of {keys:?}"))
            })
            .collect();
        run.sort_unstable();
        run.dedup();
        assert!(!run.is_empty(), "ENGRAM_MEASURE_ARM names none of {keys:?}");
        run
    }

    /// Every key a run of misses unwraps is on the trail, one `unwrap`
    /// record each: what the measurement above times the telling of is a
    /// record the trail writes (L-1136).
    #[test]
    fn every_key_record_a_run_of_misses_tells_reaches_the_trail() {
        // In every arm the measurements compare: each delivers every record,
        // so none of them times a refusal.
        for arm in [KeyArm::Aside, KeyArm::Sent, KeyArm::Eager] {
            let dir = std::env::temp_dir().join(format!("engram-trail-key-wakes-{arm:?}-{}", std::process::id()));
            let _ = std::fs::remove_dir_all(&dir);
            let ring = a_ring();
            let trail = started(&dir, &ring, &AuditSettings::default());
            trail.tell_key_records(arm);
            let realm = Realm(12);
            let id = ring.provision(realm, crate::unix_ms()).expect("a key");
            const MISSES: usize = 200;
            for _ in 0..MISSES {
                a_miss(&ring, id);
            }
            trail
                .durable(Realm(3), None, Some(1), AuditEvent::tls_refused(), Duration::from_secs(10))
                .expect("a record after the misses");
            assert!(trail.stop(Duration::from_secs(10)), "the trail did not stop");
            let unwrapped = records_of(&dir, &ring)
                .into_iter()
                .filter(|r| matches!(&r.event, AuditEvent::Key { op, key_realm, .. } if op == "unwrap" && *key_realm == realm))
                .count();
            let _ = std::fs::remove_dir_all(&dir);
            assert_eq!(unwrapped, MISSES, "{arm:?}: a key record a miss told did not reach the trail");
        }
    }

    /// The key records of a realm's key, `unwrap`s, in the order the chain
    /// holds them, each with its place among every record.
    fn unwraps_of(dir: &Path, ring: &Arc<KeyRing>, realm: Realm) -> Vec<usize> {
        records_of(dir, ring)
            .into_iter()
            .enumerate()
            .filter(|(_, r)| matches!(&r.event, AuditEvent::Key { op, key_realm, .. } if op == "unwrap" && *key_realm == realm))
            .map(|(i, _)| i)
            .collect()
    }

    /// A key record is held aside, waking nothing (L-1136), and the trail's
    /// next pass takes it before what is sent after it: a miss's record is
    /// on the chain ahead of the record its own thread sent next, which woke
    /// the trail.
    #[test]
    fn a_key_record_held_aside_is_written_before_what_its_thread_sends_after_it() {
        let dir = std::env::temp_dir().join(format!("engram-trail-key-aside-order-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let ring = a_ring();
        let trail = started(&dir, &ring, &AuditSettings::default());
        let realm = Realm(13);
        let id = ring.provision(realm, crate::unix_ms()).expect("a key");
        trail
            .durable(Realm(3), None, Some(1), AuditEvent::tls_refused(), Duration::from_secs(10))
            .expect("the key's creation taken");
        a_miss(&ring, id);
        assert_eq!(lock(&trail.lazy_room.aside).records.len(), 1, "the miss's record is held aside");
        let after = trail
            .durable(Realm(3), None, Some(1), AuditEvent::tls_refused(), Duration::from_secs(10))
            .expect("a record after the miss");
        assert!(lock(&trail.lazy_room.aside).records.is_empty(), "the pass that took the record after it left it aside");
        assert!(trail.stop(Duration::from_secs(10)), "the trail did not stop");
        let unwraps = unwraps_of(&dir, &ring, realm);
        let _ = std::fs::remove_dir_all(&dir);
        assert_eq!(unwraps.len(), 1, "the miss's record");
        assert!((unwraps[0] as u64) < after, "the miss's record is behind the record sent after it: {unwraps:?}, {after}");
    }

    /// With nothing else sent, the trail's tick takes what is held aside:
    /// within a second, not at its next record whenever that comes.
    #[test]
    fn a_key_record_held_aside_reaches_the_chain_on_the_trails_tick() {
        let dir = std::env::temp_dir().join(format!("engram-trail-key-aside-tick-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let ring = a_ring();
        let trail = started(&dir, &ring, &AuditSettings::default());
        let realm = Realm(14);
        let id = ring.provision(realm, crate::unix_ms()).expect("a key");
        // The provision's own record is held aside too: taken first.
        let deadline = std::time::Instant::now() + Duration::from_secs(10);
        while !lock(&trail.lazy_room.aside).records.is_empty() {
            assert!(std::time::Instant::now() < deadline, "the trail's tick did not take the key's creation");
            std::thread::sleep(Duration::from_millis(20));
        }
        a_miss(&ring, id);
        let told = std::time::Instant::now();
        while !lock(&trail.lazy_room.aside).records.is_empty() {
            assert!(
                told.elapsed() < Duration::from_secs(5),
                "a key record held aside was not taken by the trail's tick"
            );
            std::thread::sleep(Duration::from_millis(20));
        }
        assert!(trail.stop(Duration::from_secs(10)), "the trail did not stop");
        let unwraps = unwraps_of(&dir, &ring, realm);
        let _ = std::fs::remove_dir_all(&dir);
        assert_eq!(unwraps.len(), 1, "the miss's record is on the chain");
    }

    /// The record that makes [`KEY_RECORDS_A_WAKE`] held aside is sent on the
    /// channel, and wakes the trail for them all: the pass it wakes takes
    /// those held aside first, then it, in the order they were told.
    #[test]
    fn the_key_record_that_makes_a_wake_is_sent_and_its_pass_takes_those_held_aside_first() {
        let dir = std::env::temp_dir().join(format!("engram-trail-key-aside-wake-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let ring = a_ring();
        let trail = started(&dir, &ring, &AuditSettings::default());
        let realm = Realm(15);
        let id = ring.provision(realm, crate::unix_ms()).expect("a key");
        trail
            .durable(Realm(3), None, Some(1), AuditEvent::tls_refused(), Duration::from_secs(10))
            .expect("the key's creation taken");
        // The trail held at its next pass, the misses' records stay where
        // they were put.
        let paused = lock(&trail.paused);
        for _ in 0..KEY_RECORDS_A_WAKE - 1 {
            a_miss(&ring, id);
        }
        assert_eq!(lock(&trail.lazy_room.aside).records.len(), KEY_RECORDS_A_WAKE - 1, "held aside");
        a_miss(&ring, id);
        assert_eq!(
            lock(&trail.lazy_room.aside).records.len(),
            KEY_RECORDS_A_WAKE - 1,
            "the record that makes a wake was held aside, not sent"
        );
        drop(paused);
        trail
            .durable(Realm(3), None, Some(1), AuditEvent::tls_refused(), Duration::from_secs(10))
            .expect("a record after the misses");
        assert!(lock(&trail.lazy_room.aside).records.is_empty());
        assert!(trail.stop(Duration::from_secs(10)), "the trail did not stop");
        let unwraps = unwraps_of(&dir, &ring, realm);
        let _ = std::fs::remove_dir_all(&dir);
        assert_eq!(unwraps.len(), KEY_RECORDS_A_WAKE, "every miss's record is on the chain");
        assert!(unwraps.windows(2).all(|w| w[1] == w[0] + 1), "the misses' records are one run, in order: {unwraps:?}");
    }

    /// The ring a server or library database opens over a key table held to
    /// no witness, with no data directory and none recorded, reserves a
    /// tenant's nonce streams a block of `UNWITNESSED_STREAM_BLOCK` at a time
    /// (ledger L-1681). A store's sealers for a tenant, one for each of its
    /// 16 writer shards and each namespace it writes, draw on the tenant's
    /// generation's one pool, and each reservation is a durable rewrite of the
    /// table. Eight namespaces' sealers are drawn here, then the table read
    /// with the ring gone: its fence is where the next reservation starts.
    /// With the ring's default block of 64 they reserved twice, the fence at
    /// 128.
    #[test]
    fn a_key_table_held_to_no_witness_reserves_a_tenants_streams_in_blocks_of_its_own() {
        use engram_keystore::table::UNWITNESSED_STREAM_BLOCK;
        const SHARDS: u32 = 16;
        const NAMESPACES: u32 = 8;
        let dir = std::env::temp_dir().join(format!("engram-unwitnessed-block-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join("conf")).expect("dir");
        let lit = |rel: &str| format!("'{}'", dir.join(rel).display());
        let sec = SecurityConfig::parse(&format!(
            "[keys]\nkeystore = {}\nunlock_file = {}\n",
            lit("conf/keystore"),
            lit("conf/unlock")
        ))
        .expect("the test configuration parses");
        let keys = sec.keys.as_ref().expect("keys");
        let ring = open_ring(keys, None).expect("the key ring");
        assert!(FileKeyTable::open_read_only(&keys.keystore.with_extension("table")).expect("the table").witnesses().is_empty());
        let realm = Realm(7);
        let id = ring.provision(realm, 1_000).expect("the tenant's key");
        for ns in 1..=NAMESPACES {
            for _ in 0..SHARDS {
                ring.sealer_in(realm, engram_key::Namespace(ns), 1_000).expect("a sealer");
            }
        }
        ring.release_table();
        drop(ring);
        let table = FileKeyTable::open(&keys.keystore.with_extension("table")).expect("the key table");
        let fence = table.reserve_streams(id, 0).expect("its fence").start;
        drop(table);
        let _ = std::fs::remove_dir_all(&dir);
        assert_eq!(
            fence,
            UNWITNESSED_STREAM_BLOCK,
            "{} sealers of a tenant over a table held to no witness reserved up to stream {fence}, where one block \
             of {UNWITNESSED_STREAM_BLOCK} holds them",
            SHARDS * NAMESPACES
        );
    }

    /// A TEST THREAD WAITS A LOADED RUNNER'S BOUND FOR THE TRAIL UNLESS IT
    /// ASKS FOR THE SERVER'S (ledger L-2001): the bound a healthy trail's
    /// tests wait, and the one a test that stalls the trail keeps, restored in
    /// turn as the guards drop.
    #[test]
    fn a_test_thread_waits_a_loaded_runners_bound_unless_it_asks_for_the_servers() {
        let servers = Duration::from_secs(2);
        assert_eq!(trail_wait(servers), TrailWait::PATIENT);
        {
            let _stalled = TrailWait::servers();
            assert_eq!(trail_wait(servers), servers);
            {
                let _again = TrailWait::servers();
                assert_eq!(trail_wait(servers), servers);
            }
            assert_eq!(trail_wait(servers), servers, "a nested guard restored the patient bound under its own");
        }
        assert_eq!(trail_wait(servers), TrailWait::PATIENT, "the server's bound outlived its guard");
        let elsewhere = std::thread::spawn(move || trail_wait(servers)).join().expect("joined");
        assert_eq!(elsewhere, TrailWait::PATIENT, "another thread took this one's bound");
    }

    // ─── The trail's own files after its records, and what a crash between them loses (ledger L-2552) ──

    /// How long a test of the trail's own files waits for anything.
    const FILES_WAIT: Duration = Duration::from_secs(60);

    /// What the trail answers a record a caller waits on.
    type TicketAnswer = Result<u64, String>;

    /// A record's ticket, kept where the trail's thread can look at it.
    type KeptTicket = Arc<std::sync::Mutex<Option<Receiver<TicketAnswer>>>>;

    /// A record's answer, once one has looked and found it.
    type KeptAnswer = Arc<std::sync::Mutex<Option<TicketAnswer>>>;

    /// A trail's own files held at one step through
    /// [`AuditHandle::delay_files`]: the first time the step begins after
    /// the record offered through [`HeldFiles::offer`] is answered — in the
    /// files of the pass that answered it — the trail's thread waits there
    /// until [`HeldFiles::go`]. Every step the files begin after that is
    /// noted, in order.
    #[derive(Default)]
    struct HeldFiles {
        ticket: KeptTicket,
        answer: KeptAnswer,
        at: Arc<AtomicBool>,
        go: Arc<AtomicBool>,
        after: Arc<std::sync::Mutex<Vec<&'static str>>>,
    }

    impl HeldFiles {
        /// Hold `trail`'s files at `step`.
        fn at(trail: &AuditHandle, step: &'static str) -> HeldFiles {
            let held = HeldFiles::default();
            let (ticket, answer, at, go, after) = (
                Arc::clone(&held.ticket),
                Arc::clone(&held.answer),
                Arc::clone(&held.at),
                Arc::clone(&held.go),
                Arc::clone(&held.after),
            );
            trail.delay_files(move |s| {
                if go.load(Ordering::SeqCst) {
                    lock(&after).push(s);
                    return Duration::ZERO;
                }
                let answered = {
                    let mut answer = lock(&answer);
                    if answer.is_none() {
                        *answer = lock(&ticket).as_ref().and_then(|t| t.try_recv().ok());
                    }
                    answer.is_some()
                };
                if s == step && answered && !at.swap(true, Ordering::SeqCst) {
                    let deadline = std::time::Instant::now() + FILES_WAIT;
                    while !go.load(Ordering::SeqCst) && std::time::Instant::now() < deadline {
                        std::thread::sleep(Duration::from_millis(1));
                    }
                }
                Duration::ZERO
            });
            held
        }

        /// Offer `event` to `trail`, filed under `realm` and acted by
        /// `actor`, its ticket handed to the hold before the trail can answer
        /// it: the trail is paused meanwhile.
        fn offer(&self, trail: &AuditHandle, realm: Realm, actor: Option<(Realm, &str, &str)>, event: AuditEvent) {
            let paused = trail.pause();
            let ticket = trail.ticketed(realm, actor, Some(1), event).expect("the trail takes the record");
            *lock(&self.ticket) = Some(ticket);
            drop(paused);
        }

        /// Wait for the trail's thread to reach the held step: the record's
        /// sequence number, answered durable.
        fn reached(&self) -> u64 {
            let deadline = std::time::Instant::now() + FILES_WAIT;
            while !self.at.load(Ordering::SeqCst) {
                assert!(std::time::Instant::now() < deadline, "the trail's files never reached the held step");
                std::thread::sleep(Duration::from_millis(5));
            }
            match lock(&self.answer).clone() {
                Some(Ok(seq)) => seq,
                other => panic!("the record was not answered durable: {other:?}"),
            }
        }

        /// Let the trail's thread go on.
        fn go(&self) {
            self.go.store(true, Ordering::SeqCst);
        }

        /// Wait, once let go, until the files have done a rotation step:
        /// they have come to the export after one.
        fn until_rotated(&self) {
            let deadline = std::time::Instant::now() + FILES_WAIT;
            loop {
                {
                    let after = lock(&self.after);
                    if let Some(i) = after.iter().position(|s| *s == "rotation") {
                        if after[i + 1..].contains(&"export") {
                            return;
                        }
                    }
                }
                assert!(std::time::Instant::now() < deadline, "the trail's files never did a rotation step");
                std::thread::sleep(Duration::from_millis(5));
            }
        }
    }

    /// `from`'s files and directories copied to `to`, the trail's thread held
    /// between two of its writes: what a crash at that moment leaves.
    fn crash_image(from: &Path, to: &Path) {
        std::fs::create_dir_all(to).expect("mkdir");
        for e in std::fs::read_dir(from).expect("read the directory") {
            let e = e.expect("an entry");
            let (source, copy) = (e.path(), to.join(e.file_name()));
            if source.is_dir() {
                crash_image(&source, &copy);
            } else {
                std::fs::copy(&source, &copy).expect("copy a file");
            }
        }
    }

    /// A trail's directory, and the one its crash image is copied to, both
    /// new.
    fn files_dirs(name: &str) -> (PathBuf, PathBuf) {
        let dir = std::env::temp_dir().join(format!("engram-trail-files-{name}-{}", std::process::id()));
        let crash = std::env::temp_dir().join(format!("engram-trail-files-{name}-{}-crash", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let _ = std::fs::remove_dir_all(&crash);
        (dir, crash)
    }

    /// The settings of a trail in `dir` that exports every record, its
    /// subjects resolved, as a JSON line to `dir/export.jsonl`.
    fn exporting(dir: &Path) -> AuditSettings {
        AuditSettings {
            export: vec![ExportTarget::Jsonl {
                path: Some(dir.join("export.jsonl")),
            }],
            ..AuditSettings::default()
        }
    }

    /// RECORDS FIRST (ledger L-2552): a record offered while the trail
    /// writes its own files waits for the step in hand, and no step after
    /// it. The files are held in their export step, a record is offered,
    /// and the files let go: every step they come to after that finds the
    /// record answered. Written one step after another before the next pass
    /// took it, the record waited on the subject table and the rotation too,
    /// and on every fsync they make; and one past the bound already waits
    /// for one more step.
    #[test]
    fn a_record_offered_while_the_trails_files_are_written_waits_for_no_step_after_the_one_in_hand() {
        let dir = std::env::temp_dir().join(format!("engram-trail-records-first-{}", std::process::id()));
        let (trail, _, _, _) = served(&dir, FullPolicy::FailClosed, BEACON_INTERVAL_MS);
        let held = HeldFiles::at(&trail, "export");
        held.offer(&trail, Realm(2), None, AuditEvent::privileged("TRACE"));
        held.reached();
        let put_off = counters::FILES_PUT_OFF.load(Ordering::SeqCst);
        // Offered while the files are held, and taken by no pass yet.
        let waiting = trail
            .ticketed(Realm(2), None, Some(2), AuditEvent::privileged("TRACE"))
            .expect("the trail takes the record");
        let answered: KeptAnswer = Arc::default();
        // Each step begun after the hold, and whether the record was
        // answered by then.
        type Seen = Arc<std::sync::Mutex<Vec<(&'static str, bool)>>>;
        let seen: Seen = Arc::default();
        {
            // Each step after the hold notes whether the record waiting was
            // answered by then: the trail answers it on this same thread, so
            // what a step finds is what it came after.
            let (answered, seen, waiting) = (Arc::clone(&answered), Arc::clone(&seen), std::sync::Mutex::new(waiting));
            trail.delay_files(move |step| {
                let mut a = lock(&answered);
                if a.is_none() {
                    *a = lock(&waiting).try_recv().ok();
                }
                lock(&seen).push((step, a.is_some()));
                Duration::ZERO
            });
        }
        held.go();
        let deadline = std::time::Instant::now() + FILES_WAIT;
        while lock(&seen).len() < 3 {
            assert!(std::time::Instant::now() < deadline, "the trail's files never ran again");
            std::thread::sleep(Duration::from_millis(5));
        }
        let seen = lock(&seen).clone();
        assert!(
            seen.iter().all(|(_, answered)| *answered),
            "a record offered while the trail's files were written waited for the files' next step: each step after \
             the hold, and whether the record was answered by then: {seen:?}"
        );
        assert!(matches!(*lock(&answered), Some(Ok(_))), "the record waiting was not answered durable");
        assert!(
            counters::FILES_PUT_OFF.load(Ordering::SeqCst) > put_off,
            "the files were not counted put off for the record waiting"
        );
        assert!(trail.stop(FILES_WAIT), "the trail did not stop");
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// NAMES DO NOT WAIT (ledger L-2552): a crash between a record's answer
    /// and the subject table's step keeps the name of the identity the
    /// record minted. The pass appends it after its answers, before the
    /// trail's own files: the crash image's chain holds the record, durable
    /// and verifiable, and the table on that disk resolves its actor; a
    /// start over the image serves. Written with the table's step, the name
    /// went with a crash before it, and the record named nobody for good.
    #[test]
    fn a_crash_between_an_answer_and_the_subject_table_keeps_the_names_its_pass_minted() {
        let (dir, crash) = files_dirs("minted");
        let ring = a_ring();
        let settings = AuditSettings::default();
        let trail = started(&dir, &ring, &settings);
        let held = HeldFiles::at(&trail, "table");
        let fresh = (Realm(2), "https://idp.example", "fresh@tenant-2.example");
        held.offer(&trail, Realm(2), Some(fresh), AuditEvent::auth_succeeded("oidc"));
        let seq = held.reached();
        crash_image(&dir, &crash);
        held.go();
        assert!(trail.stop(FILES_WAIT), "the trail did not stop");
        let cipher = KeyRingCipher::new(Arc::clone(&ring), 0).expect("the audit key");
        let logon = |at: &Path| {
            records_of(at, &ring)
                .into_iter()
                .find(|r| r.realm == Realm(2) && matches!(r.event, AuditEvent::AuthSucceeded { .. }))
                .unwrap_or_else(|| panic!("record {seq}, answered durable, is not on the chain in {}", at.display()))
        };
        let actor = logon(&crash).actor.expect("the login names its actor");
        let imaged = read_subject_table(&crash.join("audit"), &cipher).expect("the crash image's subject table");
        assert_eq!(
            imaged.resolve(actor),
            Some((fresh.1, fresh.2)),
            "a crash before the subject table's step lost the name of the identity its record minted"
        );
        let written = read_subject_table(&dir.join("audit"), &cipher).expect("the subject table");
        assert_eq!(
            written.resolve(actor),
            Some((fresh.1, fresh.2)),
            "the trail that went on did not write the identity its record minted"
        );
        // A start over the image serves, its record kept.
        let again = started(&crash, &ring, &settings);
        assert!(again.stop(FILES_WAIT), "a trail over the crash image did not stop");
        assert_eq!(logon(&crash).actor, Some(actor), "the crash image's record changed at the next start");
        let _ = std::fs::remove_dir_all(&dir);
        let _ = std::fs::remove_dir_all(&crash);
    }

    /// A crash between a record's answer and the parties' write loses the
    /// name of a source the record minted, and nothing else (ledger L-2552):
    /// a failed login's record is on the crash image's chain, naming where
    /// it came from by a pseudonym the image's parties do not resolve, and
    /// the trail that went on resolves it.
    #[test]
    fn a_crash_between_an_answer_and_the_parties_loses_only_the_names_of_parties_minted_since() {
        let (dir, crash) = files_dirs("parties");
        let ring = a_ring();
        let settings = AuditSettings::default();
        let trail = started(&dir, &ring, &settings);
        let held = HeldFiles::at(&trail, "table");
        let failed = AuditEvent::auth_failed("basic", "the password did not match")
            .naming(Some(Party::source("203.0.113.9")), Some(Party::claimed("local", "mallory")));
        held.offer(&trail, SYSTEM_REALM, None, failed);
        let seq = held.reached();
        crash_image(&dir, &crash);
        held.go();
        assert!(trail.stop(FILES_WAIT), "the trail did not stop");
        let cipher = KeyRingCipher::new(Arc::clone(&ring), 0).expect("the audit key");
        let source = records_of(&crash, &ring)
            .into_iter()
            .find(|r| matches!(r.event, AuditEvent::AuthFailed { .. }))
            .unwrap_or_else(|| panic!("record {seq}, answered durable, is not on the crash image's chain"))
            .event
            .source()
            .and_then(Party::pseudonym)
            .expect("the failed login names its source");
        let imaged = read_subject_table(&crash.join("audit"), &cipher).expect("the crash image's subject table");
        assert_eq!(imaged.resolve(source), None, "the source was in the parties before its pass's files were written");
        let written = read_subject_table(&dir.join("audit"), &cipher).expect("the subject table");
        assert!(written.resolve(source).is_some(), "the trail that went on did not write the source its record minted");
        let again = started(&crash, &ring, &settings);
        assert!(again.stop(FILES_WAIT), "a trail over the crash image did not stop");
        let _ = std::fs::remove_dir_all(&dir);
        let _ = std::fs::remove_dir_all(&crash);
    }

    /// A crash between a record's answer and its export loses no record
    /// (ledger L-2552): the export target of the crash image lacks it, and
    /// its cursor stands before it, so the next start exports it, once.
    #[test]
    fn a_crash_between_an_answer_and_the_export_loses_no_record_the_next_start_exports_it() {
        let (dir, crash) = files_dirs("export");
        let ring = a_ring();
        let trail = started(&dir, &ring, &exporting(&dir));
        let held = HeldFiles::at(&trail, "export");
        held.offer(&trail, SYSTEM_REALM, None, AuditEvent::privileged("TRACE"));
        let seq = held.reached();
        crash_image(&dir, &crash);
        held.go();
        assert!(trail.stop(FILES_WAIT), "the trail did not stop");
        let exported = |at: &Path| {
            std::fs::read_to_string(at.join("export.jsonl"))
                .unwrap_or_default()
                .lines()
                .filter(|l| {
                    serde_json::from_str::<serde_json::Value>(l).expect("an exported record is JSON")["seq"]
                        .as_u64()
                        == Some(seq)
                })
                .count()
        };
        assert_eq!(exported(&dir), 1, "the trail that went on did not export the record once");
        assert_eq!(exported(&crash), 0, "the record was exported before its pass's files were written");
        let again = started(&crash, &ring, &exporting(&crash));
        assert!(again.stop(FILES_WAIT), "a trail over the crash image did not stop");
        assert_eq!(exported(&crash), 1, "the next start did not export the record the crash left unexported, once");
        let _ = std::fs::remove_dir_all(&dir);
        let _ = std::fs::remove_dir_all(&crash);
    }

    /// A crash between a record's answer and a rotation loses nothing
    /// (ledger L-2552): the record past its retention is still on the crash
    /// image's chain, a retention being a minimum, and the next start's
    /// first pass drops it, as a rotation does.
    #[test]
    fn a_crash_between_an_answer_and_a_rotation_loses_nothing_the_next_start_rotates() {
        let (dir, crash) = files_dirs("rotation");
        let ring = a_ring();
        // Every record is past its retention as it is written, and the
        // rotation is due every second.
        let settings = AuditSettings {
            retention_days: 0,
            rotation_interval_secs: 1,
            ..AuditSettings::default()
        };
        let trail = started(&dir, &ring, &settings);
        let held = HeldFiles::at(&trail, "rotation");
        held.offer(&trail, SYSTEM_REALM, None, AuditEvent::privileged("TRACE"));
        let seq = held.reached();
        crash_image(&dir, &crash);
        held.go();
        assert!(trail.stop(FILES_WAIT), "the trail did not stop");
        let traced = |at: &Path| {
            records_of(at, &ring)
                .iter()
                .filter(|r| matches!(&r.event, AuditEvent::Privileged { op, .. } if op.as_str() == "TRACE"))
                .count()
        };
        assert_eq!(traced(&crash), 1, "record {seq}, past its retention, was dropped before its pass's rotation");
        // The next start's first files rotate it away.
        let again = started(&crash, &ring, &settings);
        let rotated = HeldFiles::at(&again, "never");
        rotated.go();
        rotated.until_rotated();
        assert!(again.stop(FILES_WAIT), "a trail over the crash image did not stop");
        assert_eq!(traced(&crash), 0, "the next start's rotation did not drop the record past its retention");
        assert!(
            records_of(&crash, &ring).iter().any(|r| matches!(r.event, AuditEvent::Rotated { .. })),
            "the next start's rotation is not on the record"
        );
        let _ = std::fs::remove_dir_all(&dir);
        let _ = std::fs::remove_dir_all(&crash);
    }

    /// The trail times its sync, beacon and all, and the longest a record
    /// waited for its answer, and tells the bell which step it is in, as
    /// the release thread names a late record's (ledger L-2552). Its sync is
    /// held back until the test has read the step.
    #[test]
    fn the_trail_times_its_sync_and_tells_the_bell_the_step_it_is_in() {
        const SLOW: Duration = Duration::from_millis(150);
        let dir = std::env::temp_dir().join(format!("engram-trail-timed-{}", std::process::id()));
        let (trail, _, _, _) = served(&dir, FullPolicy::FailClosed, BEACON_INTERVAL_MS);
        let slow_syncs = counters::SLOW_SYNCS.load(Ordering::SeqCst);
        let (in_sync, go) = (Arc::new(AtomicBool::new(false)), Arc::new(AtomicBool::new(false)));
        {
            let (in_sync, go) = (Arc::clone(&in_sync), Arc::clone(&go));
            trail.delay_syncs(move |_| {
                if !in_sync.swap(true, Ordering::SeqCst) {
                    let deadline = std::time::Instant::now() + FILES_WAIT;
                    while !go.load(Ordering::SeqCst) && std::time::Instant::now() < deadline {
                        std::thread::sleep(Duration::from_millis(1));
                    }
                    return SLOW;
                }
                Duration::ZERO
            });
        }
        let ticket = trail
            .ticketed(Realm(2), None, Some(1), AuditEvent::privileged("TRACE"))
            .expect("the trail takes the record");
        let deadline = std::time::Instant::now() + FILES_WAIT;
        while !in_sync.load(Ordering::SeqCst) {
            assert!(std::time::Instant::now() < deadline, "the trail's sync never began");
            std::thread::sleep(Duration::from_millis(5));
        }
        let (step, _) = trail.answered().step();
        assert_eq!(step, TrailStep::Sync, "the bell does not say the trail is in its sync");
        go.store(true, Ordering::SeqCst);
        assert!(matches!(ticket.recv_timeout(FILES_WAIT), Ok(Ok(_))), "the record was not answered durable");
        let slow = SLOW.as_micros() as u64;
        assert!(counters::SYNC_MAX_MICROS.load(Ordering::SeqCst) >= slow, "the slow sync was not timed");
        assert!(counters::SLOW_SYNCS.load(Ordering::SeqCst) > slow_syncs, "the slow sync was not counted slow");
        assert!(
            counters::STEP_MAX_MICROS[2].load(Ordering::SeqCst) >= slow,
            "the sync step's longest time is short of the slow sync"
        );
        assert!(
            counters::ANSWERED_AGE_MAX_MICROS.load(Ordering::SeqCst) >= slow,
            "the record's wait for its answer is short of the slow sync it waited on"
        );
        // The trail rings after it has answered (`Rings::answered`), so the
        // answer may be read here before the ring.
        let deadline = std::time::Instant::now() + FILES_WAIT;
        while trail.answered().rung_at_us() == 0 {
            assert!(std::time::Instant::now() < deadline, "the trail never rang");
            std::thread::sleep(Duration::from_millis(1));
        }
        assert!(trail.stop(FILES_WAIT), "the trail did not stop");
        let _ = std::fs::remove_dir_all(&dir);
    }

    // ─── Under a load that never stops (ledger L-2552) ──

    /// A session opening from a source of its own, the `i`th: a lazy record
    /// that names a new party in its realm.
    fn opening_from(i: u64) -> AuditEvent {
        let address = format!("2001:db8:{:x}:{:x}::1", i >> 16, i & 0xffff);
        AuditEvent::session_opened_from(false, "socket").naming(Some(Party::source(&address)), None)
    }

    /// A load on `trail` that never stops while it is set: each pass's sync
    /// offers a lazy opening from a new source, in one of `realms` realms in
    /// turn, so that whenever the trail's files look, a record waits, and
    /// whatever else the test asks of the sync is asked after it (`then`).
    fn loaded(trail: &AuditHandle, realms: u32, then: impl Fn() + Send + Sync + 'static) {
        let load = std::sync::Mutex::new(trail.clone());
        let next = AtomicU64::new(1);
        trail.delay_syncs(move |_| {
            let i = next.fetch_add(1, Ordering::Relaxed);
            let realm = Realm(1 + u32::try_from(i % u64::from(realms)).expect("a realm"));
            lock(&load).lazy(realm, Some(i), opening_from(i));
            then();
            Duration::ZERO
        });
    }

    /// The parties files in `dir`, written whole.
    fn party_files_count(dir: &Path) -> usize {
        std::fs::read_dir(dir)
            .map(|entries| {
                entries
                    .filter_map(Result::ok)
                    .filter(|e| e.path().extension().is_some_and(|x| x == "pty"))
                    .count()
            })
            .unwrap_or(0)
    }

    /// THE BOUND (ledger L-2552): under a load that never stops, a record
    /// waiting at every look, the trail's files are put off for
    /// [`FILES_PUT_OFF_AT_MOST_MS`] and then go on one step a pass, and the
    /// parties files of every realm the load names are written within a few
    /// passes of the bound: the clock of putting off is not let go while
    /// some are left. Never written under load, written only past a longer
    /// bound, or put off the whole bound again after each file, they are
    /// not.
    #[test]
    fn under_a_load_that_never_stops_the_parties_files_are_written_within_their_bound() {
        const REALMS: u32 = 4;
        let dir = std::env::temp_dir().join(format!("engram-trail-files-bound-{}", std::process::id()));
        let (trail, _, _) = over_a_table(&dir, &Subjects::new(), table_cipher());
        loaded(&trail, REALMS, || {});
        // The first record: each pass's sync then leaves the next waiting.
        trail.lazy(Realm(1), Some(0), opening_from(0));
        let started = std::time::Instant::now();
        // Five seconds, as the constant is meant to say, and seven for a busy
        // machine: written here and not read from it, or a longer one would
        // be waited out and pass.
        let bound = Duration::from_secs(5 + 7);
        let parties = dir.join(PARTY_DIR);
        while party_files_count(&parties) < REALMS as usize {
            assert!(
                started.elapsed() < bound,
                "under a load that never stops, {} of {REALMS} realms' parties files were written in {bound:?}, the \
                 files put off for {FILES_PUT_OFF_AT_MOST_MS} ms at most",
                party_files_count(&parties)
            );
            std::thread::sleep(Duration::from_millis(20));
        }
        trail.delay_syncs(|_| Duration::ZERO);
        assert!(trail.stop(FILES_WAIT), "the trail did not stop");
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// NAMES DO NOT WAIT, UNDER LOAD (ledger L-2552): with a record waiting
    /// at every look, the trail's files put off, a crash straight after a
    /// login's answer — held in the very next pass's sync — keeps the name of
    /// the identity it minted: the pass appended it after its answers. Left
    /// to the subject table's step, which the load put off for seconds, it
    /// went with the crash.
    #[test]
    fn under_load_a_name_its_pass_minted_is_on_the_disk_before_the_next_pass_syncs() {
        let (dir, crash) = files_dirs("minted-under-load");
        let ring = a_ring();
        let settings = AuditSettings::default();
        let trail = started(&dir, &ring, &settings);
        let (ticket, answer): (KeptTicket, KeptAnswer) = (Arc::default(), Arc::default());
        let (at, go) = (Arc::new(AtomicBool::new(false)), Arc::new(AtomicBool::new(false)));
        {
            let (ticket, answer, at, go) = (Arc::clone(&ticket), Arc::clone(&answer), Arc::clone(&at), Arc::clone(&go));
            // The first sync after the login's answer is held: the next pass's.
            loaded(&trail, 5, move || {
                let mut a = lock(&answer);
                if a.is_none() {
                    *a = lock(&ticket).as_ref().and_then(|t| t.try_recv().ok());
                }
                if a.is_some() && !at.swap(true, Ordering::SeqCst) {
                    drop(a);
                    let deadline = std::time::Instant::now() + FILES_WAIT;
                    while !go.load(Ordering::SeqCst) && std::time::Instant::now() < deadline {
                        std::thread::sleep(Duration::from_millis(1));
                    }
                }
            });
        }
        let fresh = (Realm(2), "https://idp.example", "loaded@tenant-2.example");
        {
            let paused = trail.pause();
            let login = trail
                .ticketed(Realm(2), Some(fresh), Some(1), AuditEvent::auth_succeeded("oidc"))
                .expect("the trail takes the login");
            *lock(&ticket) = Some(login);
            drop(paused);
        }
        let deadline = std::time::Instant::now() + FILES_WAIT;
        while !at.load(Ordering::SeqCst) {
            assert!(std::time::Instant::now() < deadline, "the pass after the login's never synced");
            std::thread::sleep(Duration::from_millis(5));
        }
        assert!(matches!(*lock(&answer), Some(Ok(_))), "the login was not answered durable");
        crash_image(&dir, &crash);
        trail.delay_syncs(|_| Duration::ZERO);
        go.store(true, Ordering::SeqCst);
        assert!(trail.stop(FILES_WAIT), "the trail did not stop");
        let cipher = KeyRingCipher::new(Arc::clone(&ring), 0).expect("the audit key");
        let actor = records_of(&crash, &ring)
            .into_iter()
            .find(|r| r.realm == Realm(2) && matches!(r.event, AuditEvent::AuthSucceeded { .. }))
            .expect("the login, answered durable, is on the crash image's chain")
            .actor
            .expect("the login names its actor");
        let imaged = read_subject_table(&crash.join("audit"), &cipher).expect("the crash image's subject table");
        assert_eq!(
            imaged.resolve(actor),
            Some((fresh.1, fresh.2)),
            "under load, a crash straight after the login's answer lost the name of the identity it minted"
        );
        let again = started(&crash, &ring, &settings);
        assert!(again.stop(FILES_WAIT), "a trail over the crash image did not stop");
        let _ = std::fs::remove_dir_all(&dir);
        let _ = std::fs::remove_dir_all(&crash);
    }

    /// A crash after the files were put off (ledger L-2552): under a load
    /// that never stops, a login is answered, the files are put off for
    /// their bound, and the trail is imaged as the first step past the
    /// bound begins — the export. Every record is on the image's chain and
    /// the login's identity is named; what the image lacks is the put-off
    /// files' own: the login is not exported yet, and the next start exports
    /// it, once; and the sources the load minted are named nowhere on that
    /// disk, their parties files never written — the one loss a crash after
    /// a put-off makes.
    #[test]
    fn a_crash_after_the_files_were_put_off_keeps_every_record_and_name_but_the_parties() {
        let (dir, crash) = files_dirs("put-off");
        let ring = a_ring();
        let trail = started(&dir, &ring, &exporting(&dir));
        let put_off = counters::FILES_PUT_OFF.load(Ordering::SeqCst);
        loaded(&trail, 5, || {});
        let held = HeldFiles::at(&trail, "export");
        let fresh = (Realm(2), "https://idp.example", "put-off@tenant-2.example");
        held.offer(&trail, Realm(2), Some(fresh), AuditEvent::auth_succeeded("oidc"));
        let seq = held.reached();
        assert!(counters::FILES_PUT_OFF.load(Ordering::SeqCst) > put_off, "the files were never put off under the load");
        crash_image(&dir, &crash);
        trail.delay_syncs(|_| Duration::ZERO);
        held.go();
        assert!(trail.stop(FILES_WAIT), "the trail did not stop");
        let cipher = KeyRingCipher::new(Arc::clone(&ring), 0).expect("the audit key");
        let records = records_of(&crash, &ring);
        let actor = records
            .iter()
            .find(|r| r.realm == Realm(2) && matches!(r.event, AuditEvent::AuthSucceeded { .. }))
            .unwrap_or_else(|| panic!("record {seq}, answered durable, is not on the crash image's chain"))
            .actor
            .expect("the login names its actor");
        let source = records
            .iter()
            .find_map(|r| r.event.source().and_then(Party::pseudonym))
            .expect("the load's openings are on the crash image's chain");
        let imaged = read_subject_table(&crash.join("audit"), &cipher).expect("the crash image's subject table");
        assert_eq!(imaged.resolve(actor), Some((fresh.1, fresh.2)), "a crash after a put-off lost a name minted before it");
        assert_eq!(imaged.resolve(source), None, "the load's sources were named on the disk before the files were written");
        let exported = |at: &Path| {
            std::fs::read_to_string(at.join("export.jsonl"))
                .unwrap_or_default()
                .lines()
                .filter(|l| {
                    serde_json::from_str::<serde_json::Value>(l).expect("an exported record is JSON")["seq"]
                        .as_u64()
                        == Some(seq)
                })
                .count()
        };
        assert_eq!(exported(&crash), 0, "the login was exported while the files were put off");
        let again = started(&crash, &ring, &exporting(&crash));
        assert!(again.stop(FILES_WAIT), "a trail over the crash image did not stop");
        assert_eq!(exported(&crash), 1, "the next start did not export the login the crash left unexported, once");
        let _ = std::fs::remove_dir_all(&dir);
        let _ = std::fs::remove_dir_all(&crash);
    }

    /// THE ROTATION'S CEILING (ledger L-2552): under a load that never stops,
    /// a record waiting at every look, a rotation is put off only until it is
    /// [`ROTATION_LATE_AT_MOST_INTERVALS`] interval late, and then made with
    /// the record waiting, counted as forced. Put off for good, the chain
    /// past its retention grew without bound, and with it the disk it takes
    /// and the next rotation's rewrite.
    #[test]
    fn under_a_load_that_never_stops_a_rotation_is_made_at_most_an_interval_late() {
        let (dir, _) = files_dirs("rotation-ceiling");
        let ring = a_ring();
        // Every record is past its retention as it is written, and a
        // rotation is due every second.
        let settings = AuditSettings {
            retention_days: 0,
            rotation_interval_secs: 1,
            ..AuditSettings::default()
        };
        let trail = started(&dir, &ring, &settings);
        let forced = counters::ROTATIONS_FORCED.load(Ordering::SeqCst);
        loaded(&trail, 1, || {});
        // The first record: each pass's sync then leaves the next waiting.
        trail.lazy(Realm(1), Some(0), opening_from(0));
        let began = std::time::Instant::now();
        let bound = Duration::from_millis(FILES_PUT_OFF_AT_MOST_MS) + Duration::from_secs(10);
        while counters::ROTATIONS_FORCED.load(Ordering::SeqCst) == forced {
            assert!(
                began.elapsed() < bound,
                "under a load that never stops, no rotation was made in {bound:?}: the rotation was put off for good"
            );
            std::thread::sleep(Duration::from_millis(20));
        }
        trail.delay_syncs(|_| Duration::ZERO);
        assert!(trail.stop(FILES_WAIT), "the trail did not stop");
        assert!(
            records_of(&dir, &ring).iter().any(|r| matches!(r.event, AuditEvent::Rotated { .. })),
            "the rotation made past its ceiling is not on the record"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// The rotation's ceiling, as a rule of time alone: due an interval after
    /// the last (or at the start), and late once another interval has passed.
    #[test]
    fn a_rotation_is_late_one_interval_past_when_it_was_due() {
        const EVERY: u64 = 3_600_000;
        assert!(!rotation_late(None, 1_000, 1_000 + EVERY - 1, EVERY), "a first rotation was late before an interval");
        assert!(rotation_late(None, 1_000, 1_000 + EVERY, EVERY), "a first rotation an interval late was not late");
        assert!(!rotation_late(Some(5_000), 0, 5_000 + 2 * EVERY - 1, EVERY), "a rotation was late before an interval past due");
        assert!(rotation_late(Some(5_000), 0, 5_000 + 2 * EVERY, EVERY), "a rotation an interval past due was not late");
    }

    // ─── What an export has not sent, and the rotation (ledger L-2766) ──────

    /// The sequence numbers in the JSON lines of the export file at `at`.
    fn exported_seqs(at: &Path) -> BTreeSet<u64> {
        std::fs::read_to_string(at)
            .unwrap_or_default()
            .lines()
            // A line still being written is no line yet.
            .filter_map(|l| serde_json::from_str::<serde_json::Value>(l).ok()?["seq"].as_u64())
            .collect()
    }

    /// Wait until `f`, for as long as a test of the trail's files waits.
    fn until(what: &str, f: impl Fn() -> bool) {
        let deadline = std::time::Instant::now() + FILES_WAIT;
        while !f() {
            assert!(std::time::Instant::now() < deadline, "waited in vain: {what}");
            std::thread::sleep(Duration::from_millis(5));
        }
    }

    /// A HEALTHY EXPORT IS SENT EVERY RECORD, WHATEVER ROTATES. The trail's
    /// files are held in their export; a second record comes, and the files,
    /// let go, stop for it past the export. Its pass goes on where they
    /// stopped, at the subject table and then the rotation: a record already
    /// past its retention is rotated there, and the export has not seen it.
    #[test]
    fn a_record_that_comes_between_the_export_and_the_rotation_is_exported() {
        let (dir, crash) = files_dirs("rotated-unsent");
        let ring = a_ring();
        // Past its retention as it is written, and a rotation at every run.
        let settings = AuditSettings {
            retention_days: 0,
            rotation_interval_secs: 0,
            ..exporting(&dir)
        };
        let trail = started(&dir, &ring, &settings);
        let held = HeldFiles::at(&trail, "export");
        held.offer(&trail, SYSTEM_REALM, None, AuditEvent::privileged("TRACE"));
        let first = held.reached();
        let between = trail
            .ticketed(SYSTEM_REALM, None, Some(2), AuditEvent::privileged("TRACE"))
            .expect("the trail takes the record");
        held.go();
        let between = between.recv_timeout(FILES_WAIT).expect("an answer").expect("it is durable");
        // An export that began after the rotation has ended: whatever of the
        // two is still to be sent has been. No record is offered to wait on:
        // one that came within that export would be lost as the second is.
        until("an export after the rotation comes to its end", || {
            let steps = lock(&held.after);
            let mut after = steps.iter().skip_while(|s| **s != "rotation").skip_while(|s| **s != "export");
            after.next().is_some() && after.next().is_some()
        });
        let steps = lock(&held.after).clone();
        let sent = exported_seqs(&dir.join("export.jsonl"));
        assert!(trail.stop(FILES_WAIT), "the trail did not stop");
        let _ = std::fs::remove_dir_all(&dir);
        let _ = std::fs::remove_dir_all(&crash);
        assert_eq!(
            steps.iter().take(2).copied().collect::<Vec<_>>(),
            ["table", "rotation"],
            "the premise: the files went on past the export with the second record written: {steps:?}"
        );
        assert!(sent.contains(&first), "the fixture: the first record was not exported: {sent:?}");
        assert!(sent.contains(&between), "record {between} was rotated away and never exported: {sent:?}");
    }

    const DAY_MS: u64 = 24 * 3600 * 1000;

    /// A trail that takes a record a day, exports and rotates each day at
    /// the default retention, to a file that refuses every write for `down`
    /// days and then takes them: the records made, and those the file holds.
    fn an_export_down_for(down: u64) -> (BTreeSet<u64>, BTreeSet<u64>) {
        let (dir, _) = files_dirs(&format!("down-{down}"));
        std::fs::create_dir_all(&dir).expect("mkdir");
        let ring = a_ring();
        let cipher: Arc<dyn AuditCipher> = Arc::new(KeyRingCipher::new(ring, 0).expect("the audit key"));
        let mut log = AuditLog::in_memory(
            Arc::clone(&cipher),
            Arc::new(SystemKeyRng::new()),
            retention(&AuditSettings::default()),
            Box::new(MemoryBeacons::default()),
            1_000_000,
        );
        let export = dir.join("export.jsonl");
        std::fs::write(&export, "").expect("the export's file");
        let target = ExportTarget::Jsonl {
            path: Some(export.clone()),
        };
        let mut exporter = Exporter::new(&target, dir.join("export-0.cursor"), 300_000).expect("an exporter");
        // Opened to read, it refuses every write.
        exporter.sink = Sink::File(std::fs::File::open(&export).expect("open"));
        let (mut made, mut told) = (BTreeSet::new(), None);
        for day in 0..=down {
            if day == down {
                let back = std::fs::OpenOptions::new().append(true).open(&export).expect("open");
                exporter.sink = Sink::File(back);
            }
            made.insert(log.record(day * DAY_MS, Realm(7), None, Some(day), AuditEvent::tls_refused()).expect("recorded"));
            exporter.export(&log, cipher.as_ref(), SubjectExport::Resolved);
            rotate_trail(&mut log, std::slice::from_ref(&exporter), day * DAY_MS, None, &|| None, &mut told)
                .expect("rotated");
        }
        let sent = exported_seqs(&export);
        let _ = std::fs::remove_dir_all(&dir);
        (made, sent)
    }

    /// AT THE DEFAULT RETENTION, A YEAR, A FILE THAT IS DOWN FOR DAYS LOSES
    /// NOTHING: what it was not sent waits on the chain, and is sent when it
    /// takes writes again.
    #[test]
    fn a_file_export_down_for_days_is_sent_every_record_at_the_default_retention() {
        for down in [1, 30, 364] {
            let (made, sent) = an_export_down_for(down);
            let lost: Vec<_> = made.difference(&sent).collect();
            assert!(lost.is_empty(), "down for {down} days, the export lost {lost:?} of {}", made.len());
        }
    }

    /// And one that is down for longer than the retention.
    #[test]
    fn a_file_export_down_for_longer_than_the_retention_is_sent_every_record() {
        let (made, sent) = an_export_down_for(400);
        let lost: Vec<_> = made.difference(&sent).collect();
        assert!(lost.is_empty(), "down for 400 days, the export lost {} of {}: {lost:?}", lost.len(), made.len());
    }

    /// A SYSLOG COLLECTOR THAT WAS DOWN AS THE SERVER ENDED IS SENT WHAT IT
    /// MISSED, at the default retention: the records are on the chain. The
    /// collector is away while a record is written; the server ends there, as
    /// a crash ends it, and the next one finds the collector back.
    #[test]
    fn a_syslog_collector_down_across_a_restart_is_sent_what_it_missed() {
        use std::io::Read;
        let (dir, crash) = files_dirs("syslog-down");
        let ring = a_ring();
        let to = |port: u16| AuditSettings {
            export: vec![ExportTarget::Syslog {
                address: format!("127.0.0.1:{port}"),
                tls: false,
                ca: None,
                server_name: None,
            }],
            ..AuditSettings::default()
        };
        // A port nobody listens on.
        let away = std::net::TcpListener::bind("127.0.0.1:0").expect("a port").local_addr().expect("its port").port();
        let trail = started(&dir, &ring, &to(away));
        let missed = trail
            .durable(Realm(7), None, Some(1), AuditEvent::tls_refused(), FILES_WAIT)
            .expect("it is durable");
        let next = trail
            .durable(Realm(7), None, Some(2), AuditEvent::tls_refused(), FILES_WAIT)
            .expect("it is durable");
        // Two exports that begin with both on the chain come to their end:
        // the first queues them, and the second begins by saving the position,
        // so one that passed them as they were queued stands past them now.
        // Records offered one after another promise no more than one export:
        // each can put the files off that the one before it began.
        let begun: Arc<std::sync::Mutex<Vec<&'static str>>> = Arc::default();
        let noted = Arc::clone(&begun);
        trail.delay_files(move |step| {
            lock(&noted).push(step);
            Duration::ZERO
        });
        until("two exports come to their end", || {
            let begun = lock(&begun);
            begun.iter().rev().skip(1).filter(|s| **s == "export").count() >= 2
        });
        let held = HeldFiles::at(&trail, "rotation");
        held.offer(&trail, SYSTEM_REALM, None, AuditEvent::privileged("TRACE"));
        held.reached();
        crash_image(&dir, &crash);
        held.go();
        assert!(trail.stop(FILES_WAIT), "the trail did not stop");

        // The collector is back, at a port of its own: the sender of the trail
        // above, which a crash would have ended, cannot stand in for the next.
        let collector = std::net::TcpListener::bind("127.0.0.1:0").expect("a collector");
        let port = collector.local_addr().expect("its port").port();
        let got: Arc<std::sync::Mutex<String>> = Arc::default();
        let kept = Arc::clone(&got);
        std::thread::spawn(move || {
            for mut c in collector.incoming().flatten() {
                let kept = Arc::clone(&kept);
                std::thread::spawn(move || {
                    let mut some = [0_u8; 4096];
                    while let Ok(n) = c.read(&mut some) {
                        if n == 0 {
                            break;
                        }
                        lock(&kept).push_str(&String::from_utf8_lossy(&some[..n]));
                    }
                });
            }
        });
        let again = started(&crash, &ring, &to(port));
        let after = again
            .durable(Realm(7), None, Some(3), AuditEvent::tls_refused(), FILES_WAIT)
            .expect("it is durable");
        let has = |seq: u64| lock(&got).contains(&format!("\"seq\":{seq},"));
        until("the collector that is back is sent the next record", || has(after));
        // Lines go out in the chain's order: what is not there now is not sent.
        let missing: Vec<u64> = [missed, next].into_iter().filter(|s| !has(*s)).collect();
        assert!(again.stop(FILES_WAIT), "the second trail did not stop");
        let _ = std::fs::remove_dir_all(&dir);
        let _ = std::fs::remove_dir_all(&crash);
        assert!(missing.is_empty(), "records {missing:?}, on the chain for a year, were never sent to the collector");
    }

    /// A COLLECTOR SLOWER THAN THE TRAIL IS SENT EVERY RECORD in the end: one
    /// its sender has no room for waits for room.
    #[test]
    fn a_syslog_collector_slower_than_the_trail_is_sent_every_record() {
        let (dir, _) = files_dirs("syslog-slow");
        std::fs::create_dir_all(&dir).expect("mkdir");
        let ring = a_ring();
        let cipher: Arc<dyn AuditCipher> = Arc::new(KeyRingCipher::new(ring, 0).expect("the audit key"));
        let mut log = AuditLog::in_memory(
            Arc::clone(&cipher),
            Arc::new(SystemKeyRng::new()),
            retention(&AuditSettings::default()),
            Box::new(MemoryBeacons::default()),
            1_000,
        );
        // Room for one line, taken by the sender between two passes.
        let (tx, rx) = sync_channel(1);
        let mut exporter = Exporter {
            sink: Sink::Syslog(syslog::Outbox {
                lines: tx,
                handed: Arc::default(),
                ahead: syslog::AHEAD,
            }),
            cursor_path: dir.join("export-0.cursor"),
            next: 0,
            saved: 0,
            queued: 0,
            out_since: Arc::default(),
            outage_after_ms: 300_000,
            recorded: None,
        };
        for i in 0..5 {
            log.record(i, Realm(7), None, None, AuditEvent::tls_refused()).expect("recorded");
        }
        let mut taken = Vec::new();
        for _pass in 0..10 {
            exporter.export(&log, cipher.as_ref(), SubjectExport::Resolved);
            taken.extend(rx.try_iter());
        }
        let _ = std::fs::remove_dir_all(&dir);
        let missing: Vec<u64> =
            (0..5).filter(|s| !taken.iter().any(|l: &syslog::Line| l.frame.contains(&format!("\"seq\":{s},")))).collect();
        assert!(missing.is_empty(), "records {missing:?} found no room and were not sent again");
    }

    /// A log at `retention_days` holding `n` records of realm 7 made at the
    /// epoch, with its cipher.
    fn a_log_of(n: u64, retention_days: u64) -> (AuditLog, Arc<dyn AuditCipher>) {
        let cipher: Arc<dyn AuditCipher> = Arc::new(KeyRingCipher::new(a_ring(), 0).expect("the audit key"));
        let settings = AuditSettings {
            retention_days,
            ..AuditSettings::default()
        };
        let mut log = AuditLog::in_memory(
            Arc::clone(&cipher),
            Arc::new(SystemKeyRng::new()),
            retention(&settings),
            Box::new(MemoryBeacons::default()),
            1_000_000,
        );
        for i in 0..n {
            log.append(0, Realm(7), None, Some(i), AuditEvent::tls_refused()).expect("appended");
        }
        log.sync().expect("synced");
        (log, cipher)
    }

    /// An exporter to `dir`'s export file.
    fn an_exporter(dir: &Path) -> Exporter {
        std::fs::create_dir_all(dir).expect("mkdir");
        let target = ExportTarget::Jsonl {
            path: Some(dir.join("export.jsonl")),
        };
        Exporter::new(&target, dir.join("export-0.cursor"), 300_000).expect("an exporter")
    }

    /// WHAT AN EXPORT IS NOT SENT TAKES NO MORE THAN ITS BOUND, and the
    /// operator is told: more than a mebibyte waits for a target that was
    /// sent nothing, and a mebibyte may. What goes is counted, and the chain
    /// names it. Under a legal hold on their realm none go, and the bound is
    /// passed with the operator told so.
    #[test]
    fn what_waits_for_an_export_takes_no_more_than_its_bound_unless_it_is_held() {
        const MIB: u64 = 1 << 20;
        let (dir, _) = files_dirs("unsent-bound");
        let exporter = an_exporter(&dir);
        let exporters = std::slice::from_ref(&exporter);
        let n = 12_000;
        let (mut log, _) = a_log_of(n, 0);
        let held: u64 = log.entries_from(0).iter().map(engram_audit::stored_bytes).sum();
        assert!(held > MIB, "the premise: the records take {held} bytes, no more than the bound");

        log.legal_hold(Realm(7), true, DAY_MS).expect("hold");
        let mut told = None;
        rotate_trail(&mut log, exporters, DAY_MS - 1, Some(1), &|| None, &mut told).expect("rotated");
        assert_eq!(log.first_retained(), 0, "a held record went at the bound");
        assert_eq!(told, Some((true, DAY_MS - 1)), "the operator was not told the hold carried them past the bound");

        log.legal_hold(Realm(7), false, DAY_MS).expect("lift");
        let lost = counters::EXPORT_LOST.load(Ordering::Relaxed);
        let mut told = None;
        rotate_trail(&mut log, exporters, DAY_MS - 1, Some(1), &|| None, &mut told).expect("rotated");
        let first = log.first_retained();
        let kept: u64 = log.entries_from(first).iter().filter(|e| e.seq < n).map(engram_audit::stored_bytes).sum();
        let _ = std::fs::remove_dir_all(&dir);
        assert!(first > 0 && kept <= MIB, "{kept} bytes wait for the export, past the bound of {MIB}");
        assert!(kept > MIB / 10 * 9, "more went than the bound asks: {kept} bytes were kept of {MIB}");
        assert_eq!(told, Some((false, DAY_MS - 1)), "the operator was not told the records are at their bound");
        assert!(
            counters::EXPORT_LOST.load(Ordering::Relaxed) >= lost + first,
            "the {first} records let go of unsent are not counted"
        );
        let named = (n..log.len()).any(|s| {
            log.read(s).expect("opens").event
                == AuditEvent::ExportLost {
                    target: 0,
                    from: 0,
                    below: first,
                }
        });
        assert!(named, "the chain does not name the records below {first} the export was not sent");
    }

    /// The operator is told before any record goes, from three quarters of
    /// the bound; at once when a hold carries them past it; again each hour
    /// that lasts; and not while there is room.
    #[test]
    fn the_operator_is_told_of_unsent_records_before_the_bound_and_past_it() {
        let at = |unsent_bytes| Rotation {
            unsent_bytes,
            ..Rotation::default()
        };
        let hour = UNSENT_TOLD_AGAIN_MS;
        let say = |done: &Rotation, told: &mut Option<(bool, u64)>, now_ms: u64| {
            unsent_told(done, 1_000, Some(4_321), || 98_765, told, now_ms)
        };
        let mut told = None;
        assert_eq!(say(&at(700), &mut told, 5), None, "told with room left");
        let near = say(&at(800), &mut told, 10).expect("told near the bound");
        assert!(near.contains("800 bytes") && near.contains("1000"), "{near}");
        assert_eq!(say(&at(900), &mut told, 20), None, "told twice in an hour");
        let past = say(&at(1_001), &mut told, 30).expect("told as the bound is passed");
        assert!(past.contains("MORE THAN") && past.contains("legal hold"), "{past}");
        assert!(
            past.contains("takes 98765 bytes") && past.contains("has 4321 bytes free"),
            "the line does not name what is free beside what the chain takes: {past}"
        );
        assert_eq!(say(&at(1_002), &mut told, 29 + hour), None, "told twice in an hour");
        assert!(say(&at(1_002), &mut told, 30 + hour).is_some(), "not told again after an hour");
        assert_eq!(say(&at(0), &mut told, 40 + hour), None);
        assert_eq!(told, None, "the next approach is told afresh");
    }

    /// Without an export a rotation goes by the retention alone, whatever the
    /// bound: every record past it goes, and none is said to be lost.
    #[test]
    fn a_trail_that_is_not_exported_rotates_by_its_retention_alone() {
        let (mut log, _) = a_log_of(100, 0);
        let mut told = None;
        rotate_trail(&mut log, &[], DAY_MS, Some(1), &|| Some(0), &mut told).expect("rotated");
        assert_eq!((log.first_retained(), told), (100, None));
        let after: Vec<_> = (100..log.len()).map(|s| log.read(s).expect("opens").event).collect();
        assert_eq!(after, [AuditEvent::Rotated { below: 100 }]);
    }

    /// The bound is a sixty-fourth of the memory the process may use, within
    /// a least and a most; the setting is taken as it is.
    #[test]
    fn the_bound_on_unsent_records_is_a_share_of_memory_and_the_setting_is_over_it() {
        const GIB: u64 = 1 << 30;
        for (ceiling, bound) in [
            (GIB, GIB / 16),
            (4 * GIB, GIB / 16),
            (16 * GIB, GIB / 4),
            (64 * GIB, GIB),
            (1024 * GIB, GIB),
        ] {
            assert_eq!(crate::derive_unsent_audit_bytes(ceiling), bound, "at a ceiling of {ceiling} bytes");
        }
        assert_eq!(unsent_bound(Some(3), None), 3 << 20);
        assert!((GIB / 16..=GIB).contains(&unsent_bound(None, None)), "sized from memory unless set");
        // And no more than a quarter of what the volume has free.
        assert_eq!(unsent_bound(Some(3), Some(8 << 20)), 2 << 20);
        assert_eq!(unsent_bound(Some(3), Some(GIB)), 3 << 20);
        assert_eq!(unsent_bound(None, Some(0)), 0);
    }

    /// AN ORDINARY RECORD TAKES ABOUT 150 BYTES, the figure the book gives a
    /// day's records from: a connection's opening, its login and its close
    /// are each measured on a trail's own file, whose length is the sum of
    /// what its records are counted at. Past the range, the book's figure
    /// goes with it (`reference/configuration.md`, **What an export was not
    /// sent**).
    #[test]
    fn an_ordinary_audit_record_takes_what_the_book_says() {
        let (dir, _) = files_dirs("record-size");
        let ring = a_ring();
        let trail = started(&dir, &ring, &AuditSettings::default());
        let who = Some((Realm(7), "https://issuer.example", "someone"));
        let opened = AuditEvent::SessionOpened {
            tls: true,
            origin: None,
            source: Some(Party::source("192.0.2.1")),
        };
        let ordinary: Vec<u64> = [(None, opened), (who, AuditEvent::auth_succeeded("oidc")), (who, AuditEvent::SessionClosed)]
            .into_iter()
            .map(|(actor, event)| trail.durable(Realm(7), actor, Some(1), event, FILES_WAIT).expect("it is durable"))
            .collect();
        assert!(trail.stop(FILES_WAIT), "the trail did not stop");
        let wal = dir.join("audit/audit.wal");
        let (_, entries, _) = engram_log::Wal::open_anchored(&wal).expect("read the chain");
        let file = engram_log::Wal::logical_len(&wal).expect("a chain") - engram_log::WAL_HEADER_LEN as u64;
        let _ = std::fs::remove_dir_all(&dir);
        assert_eq!(entries.iter().map(engram_audit::stored_bytes).sum::<u64>(), file, "what the records are counted at");
        let sizes: Vec<u64> =
            entries.iter().filter(|e| ordinary.contains(&e.seq)).map(engram_audit::stored_bytes).collect();
        assert_eq!(sizes.len(), 3);
        assert!(sizes.iter().all(|s| (130..=170).contains(s)), "the book says about 150 bytes a record: {sizes:?}");
    }

    /// AN EXPORT FILE IS ON THE DISK BEFORE ITS POSITION IS SAVED: forced
    /// there once for all a pass writes, with no position saved yet. One the
    /// disk refuses leaves the position where it was and the target out, and
    /// the next pass writes the lines again.
    #[test]
    fn an_export_file_is_forced_to_the_disk_before_its_position_is_saved() {
        let (dir, _) = files_dirs("forced");
        let mut exporter = an_exporter(&dir);
        let (log, cipher) = a_log_of(5, 365);
        let (export, cursor) = (dir.join("export.jsonl"), dir.join("export-0.cursor"));
        // At each forcing: the records the file holds, and the position saved.
        type Seen = Arc<std::sync::Mutex<Vec<(usize, Option<String>)>>>;
        let seen: Seen = Arc::default();
        let refuse = Arc::new(AtomicBool::new(true));
        let (at, no) = (Arc::clone(&seen), Arc::clone(&refuse));
        let (file, saved) = (export.clone(), cursor.clone());
        FORCED.with(|hook| {
            *hook.borrow_mut() = Some(Box::new(move || {
                lock(&at).push((exported_seqs(&file).len(), std::fs::read_to_string(&saved).ok()));
                if no.load(Ordering::SeqCst) { Err(std::io::Error::other("the disk refuses")) } else { Ok(()) }
            }));
        });
        exporter.export(&log, cipher.as_ref(), SubjectExport::Resolved);
        let refused = (exporter.sent(), cursor.exists(), exporter.out_since.load(Ordering::Acquire) != 0);
        refuse.store(false, Ordering::SeqCst);
        exporter.export(&log, cipher.as_ref(), SubjectExport::Resolved);
        FORCED.with(|hook| *hook.borrow_mut() = None);
        let taken = (exporter.sent(), std::fs::read_to_string(&cursor).ok(), exporter.out_since.load(Ordering::Acquire));
        let seen = lock(&seen).clone();
        let _ = std::fs::remove_dir_all(&dir);
        assert_eq!(
            seen,
            [(5, None), (5, None)],
            "the export was not forced to the disk once a pass, before its position was saved"
        );
        assert_eq!(refused, (0, false, true), "a file the disk refused moved the position, or is not out");
        assert_eq!(taken, (5, Some("5".to_string()), 0));
    }

    /// The next connection to `collector`, within the wait of these tests.
    fn accepted(collector: &std::net::TcpListener) -> std::net::TcpStream {
        collector.set_nonblocking(true).expect("nonblocking");
        let deadline = std::time::Instant::now() + FILES_WAIT;
        loop {
            match collector.accept() {
                Ok((c, _)) => {
                    c.set_nonblocking(false).expect("blocking");
                    c.set_read_timeout(Some(FILES_WAIT)).expect("a read's wait");
                    return c;
                }
                Err(_) => {
                    assert!(std::time::Instant::now() < deadline, "the sender never connected");
                    std::thread::sleep(Duration::from_millis(5));
                }
            }
        }
    }

    /// A SYSLOG LINE IS HANDED OVER ONCE ITS CONNECTION HAS STOOD TWO SECONDS
    /// AFTER IT, on a connection long up as on a new one. A collector takes a
    /// line, and the position moves two seconds later. It takes a second and
    /// is gone within two: the position has not moved past it, and the next
    /// connection is sent it again.
    #[test]
    fn a_syslog_line_is_handed_over_only_once_its_connection_has_stood_after_it() {
        use std::io::Read;
        let stands = Duration::from_secs(2);
        let read = |mut from: &std::net::TcpStream, line: &str| {
            let mut got = vec![0_u8; line.len()];
            from.read_exact(&mut got).expect("a line");
            assert_eq!(String::from_utf8_lossy(&got), line, "the line the collector was sent");
        };
        let line = |seq: u64, frame: &str| syslog::Line {
            seq,
            frame: frame.to_string(),
        };
        let collector = std::net::TcpListener::bind("127.0.0.1:0").expect("a collector");
        let address = format!("127.0.0.1:{}", collector.local_addr().expect("its port").port());
        let (to, _) = syslog::start_owing(address, false, None, None, Arc::default(), Duration::from_millis(300))
            .expect("the sender starts");
        let offered = std::time::Instant::now();
        to.lines.send(line(7, "first")).expect("offered");
        let one = accepted(&collector);
        read(&one, "first");
        until("the first line is handed over", || to.handed.below() == 8);
        assert!(offered.elapsed() >= stands, "a line was counted handed over before it had stood two seconds");

        let offered = std::time::Instant::now();
        to.lines.send(line(8, "second")).expect("offered");
        read(&one, "second");
        // Time for the sender to look at the connection, and too little for
        // the line to have stood.
        std::thread::sleep(Duration::from_millis(1_200));
        let below = to.handed.below();
        let within = offered.elapsed();
        drop(one);
        assert!(within < stands, "the premise: the collector was held up for {within:?}");
        assert_eq!(below, 8, "a line was counted handed over before it had stood two seconds");
        let two = accepted(&collector);
        read(&two, "second");
        until("the second line is handed over", || to.handed.below() == 9);
    }

    /// THE BOUND IS NO MORE THAN A QUARTER OF THE FREE DISK, read at each
    /// rotation: with room for the setting's share nothing goes, and once the
    /// volume has four mebibytes free no more than one waits. Under a legal
    /// hold none go, however little is free.
    #[test]
    fn what_waits_for_an_export_takes_no_more_than_a_quarter_of_the_free_disk() {
        const MIB: u64 = 1 << 20;
        let (dir, _) = files_dirs("unsent-free");
        let exporter = an_exporter(&dir);
        let exporters = std::slice::from_ref(&exporter);
        let n = 12_000;
        let (mut log, _) = a_log_of(n, 0);
        let free = std::cell::Cell::new(Some(1 << 40));
        let mut told = None;
        let mut rotate = |log: &mut AuditLog| {
            rotate_trail(log, exporters, DAY_MS - 1, Some(64), &|| free.get(), &mut told).expect("rotated");
            (log.first_retained(), told)
        };
        assert_eq!(rotate(&mut log), (0, None), "a record went with room for all");
        free.set(None);
        assert_eq!(rotate(&mut log), (0, None), "a record went for a volume that could not be read");
        free.set(Some(4 * MIB));
        log.legal_hold(Realm(7), true, DAY_MS).expect("hold");
        assert_eq!(rotate(&mut log), (0, Some((true, DAY_MS - 1))), "a held record went for the free disk");
        log.legal_hold(Realm(7), false, DAY_MS).expect("lift");
        let (first, _) = rotate(&mut log);
        let kept: u64 = log.entries_from(first).iter().filter(|e| e.seq < n).map(stored_bytes).sum();
        let _ = std::fs::remove_dir_all(&dir);
        assert!(first > 0 && kept <= MIB, "{kept} bytes wait for the export with {} free", 4 * MIB);
        assert!(kept > MIB / 10 * 9, "more went than the bound asks: {kept} bytes were kept of {MIB}");
    }

    /// The trail reads its own volume, which has some room where this runs.
    #[test]
    fn the_free_space_of_the_trails_volume_is_read() {
        assert!(crate::volume_free_space(&std::env::temp_dir()).is_ok_and(|free| free > 0));
    }

    /// The lines a syslog sender that is played here has taken.
    fn taken(rx: &Receiver<syslog::Line>) -> Vec<u64> {
        rx.try_iter().map(|l| l.seq).collect()
    }

    /// A COLLECTOR IS SENT NOTHING `AHEAD` PAST THE SAVED POSITION, which is
    /// what a new chain resumes past. The sender's channel and its backlog
    /// are filled, four lines each, and drain to the collector before the
    /// trail's next pass saves a position: it holds eight past what is saved,
    /// the sum and no more, though there is room again and more records wait.
    /// Once they are handed over, the next pass saves that and goes on.
    #[test]
    fn a_syslog_collector_is_never_sent_more_than_a_full_channel_and_backlog_past_the_saved_position() {
        const EACH: usize = 4;
        let (dir, _) = files_dirs("syslog-ahead");
        std::fs::create_dir_all(&dir).expect("mkdir");
        let (log, cipher) = a_log_of(30, 365);
        let (tx, rx) = sync_channel(EACH);
        let handed: Arc<syslog::Handed> = Arc::default();
        let mut exporter = an_exporter(&dir);
        exporter.sink = Sink::Syslog(syslog::Outbox {
            lines: tx,
            handed: Arc::clone(&handed),
            ahead: 2 * EACH as u64,
        });
        let mut pass = || {
            exporter.export(&log, cipher.as_ref(), SubjectExport::Resolved);
            exporter.saved
        };
        assert_eq!(pass(), 0, "a position was saved past lines that are only queued");
        let mut backlog = taken(&rx);
        assert_eq!(backlog, [0, 1, 2, 3], "the channel was not filled");
        assert_eq!(pass(), 0, "a position was saved past lines that are only queued");
        // Both full: the collector takes the backlog, and then the channel.
        backlog.extend(taken(&rx));
        assert_eq!(backlog, [0, 1, 2, 3, 4, 5, 6, 7], "the backlog and the channel were not both filled");
        let saved = pass();
        assert_eq!(saved, 0, "a position was saved with nothing handed over");
        assert_eq!(taken(&rx), Vec::<u64>::new(), "a line went further past the saved position than a new chain resumes");
        handed.below.store(8, Ordering::Release);
        assert_eq!(pass(), 8, "what was handed over is not saved");
        assert_eq!(taken(&rx), [8, 9, 10, 11], "the export did not go on");
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A chain that starts further past the saved position than lines are
    /// sent is exported all the same, as after a quarantine: with no line left
    /// to stand, its start is saved and the lines follow.
    #[test]
    fn a_chain_that_starts_far_past_a_syslog_position_is_sent_from_its_start() {
        let (dir, _) = files_dirs("syslog-far");
        let (mut log, cipher) = a_log_of(30, 0);
        log.append(2 * DAY_MS, Realm(7), None, None, AuditEvent::tls_refused()).expect("appended");
        log.sync().expect("synced");
        assert_eq!(log.rotate(DAY_MS).expect("rotated"), 30);
        let (tx, rx) = sync_channel(100);
        let mut exporter = an_exporter(&dir);
        exporter.sink = Sink::Syslog(syslog::Outbox {
            lines: tx,
            handed: Arc::default(),
            ahead: 8,
        });
        exporter.export(&log, cipher.as_ref(), SubjectExport::Resolved);
        let _ = std::fs::remove_dir_all(&dir);
        assert_eq!(taken(&rx), [30, 31], "the chain was not sent from its start");
        assert_eq!(exporter.saved, 30, "its start was not saved before its lines were sent");
    }

    /// A NEW CHAIN NEVER GIVES A COLLECTOR A SEQUENCE NUMBER IT HAS SEEN: a
    /// syslog target may have been sent a full backlog and a full channel past
    /// its saved position, 200,000 lines, and a quarantine resumes past them,
    /// with a cursor or before the first is saved.
    #[test]
    fn a_new_chain_resumes_past_what_a_syslog_collector_may_have_been_sent() {
        let (dir, _) = files_dirs("floor");
        std::fs::create_dir_all(&dir).expect("mkdir");
        let file = ExportTarget::Jsonl { path: None };
        let syslog = ExportTarget::Syslog {
            address: "127.0.0.1:514".into(),
            tls: false,
            ca: None,
            server_name: None,
        };
        let unsaved = exported_floor(&dir, &[file.clone(), syslog.clone()]);
        std::fs::write(dir.join("export-0.cursor"), "40").expect("a cursor");
        std::fs::write(dir.join("export-1.cursor"), "30").expect("a cursor");
        let files = exported_floor(&dir, &[file.clone(), file.clone()]);
        let mixed = exported_floor(&dir, &[file.clone(), syslog]);
        let unnamed = exported_floor(&dir, &[file]);
        let _ = std::fs::remove_dir_all(&dir);
        assert_eq!(files, 40, "a file's position is where it stands");
        assert_eq!(
            (unsaved, mixed, unnamed),
            (200_000, 200_030, 200_030),
            "a new chain resumes where a syslog collector may have been sent lines"
        );
    }
}
