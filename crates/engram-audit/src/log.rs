//! The audit chain: a separate commit log, continuous from boot, whose
//! payloads are sealed under the audit key and whose truncation a beacon
//! detects.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use engram_crypto::{Dek, KeyError, KeyId, KeyRing, KeyRng, OpenOutcome, STABLE_EPOCH, Sealer};
use engram_key::{Namespace, Partition, Realm};
use engram_log::{
    ChainVerify, CommitLog, Entry, Op, RoutingHeader, Wal, WalAnchor, WalError, WalScan, WalTail,
};
use engram_observe::{counted, crash_point, sometimes};

use crate::record::{AuditEvent, AuditRecord, Dropped, EventClass, Pseudonym, SchemaName};
use crate::subjects::{Held, Subjects, SubjectsError};

/// The namespace every audit entry is routed under.
pub const AUDIT_NS: Namespace = Namespace(0xFFFF_FFFE);

/// The `op` of the record a start makes of an erasure it finished
/// ([`AuditLog::finish_erasures`]), whose target is the pseudonym, in hex.
pub const ERASURE_FINISHED: &str = "erasure finished at boot";

/// The `op` of the record that an erasure an administrator approved was made
/// for its request, whose target is the request's id: appended after the
/// erasure's own records, filed under the system realm, and made durable with
/// them, so a chain a crash cut short holds it only with every one of them,
/// and an approval of the request after a restart learns that it ran
/// ([`AuditLog::privileged_recorded`]) and erases nothing again. It names
/// the request, never the subject.
pub const ERASURE_MADE_FOR: &str = "erasure made for request";

/// The key-ring realm the instance AUDIT key lives under — separate from
/// every tenant key, so a tenant shred does not shred the evidence of what
/// happened to that tenant. (The records hold pseudonyms, digests and schema
/// names, never tenant values, so keeping them reveals nothing a shred
/// destroyed.)
pub const AUDIT_KEY_REALM: Realm = Realm(0xFFFF_FFFE);

/// Seals and opens audit payloads. The binding is the entry's sequence number
/// and routing header, so a payload moved to another entry opens under
/// nothing.
pub trait AuditCipher: Send + Sync {
    /// Seal a payload for the entry `binding` describes.
    fn seal(&self, plain: &[u8], binding: &[u8]) -> Result<Vec<u8>, KeyError>;
    /// Open one.
    fn open(&self, sealed: &[u8], binding: &[u8]) -> Result<Vec<u8>, AuditError>;
    /// A keyed hash of `data` under `domain` — what authenticates a beacon.
    /// Its key must not change across a rotation of the audit key: a beacon
    /// published before one is checked after it.
    fn keyed_hash(&self, domain: &[u8], data: &[u8]) -> Result<[u8; 32], KeyError>;
}

/// The audit key, held by the key ring under [`AUDIT_KEY_REALM`] — the same
/// custodian as every tenant key, a key of its own. Payloads seal under its
/// current generation; beacons are keyed under its STABLE generation, which
/// no rotation moves.
///
/// The sealer follows a rotation (remediation plan L15): it is kept with the
/// ring's [`KeyRing::key_changes`] count it was checked at, and when the
/// count has moved the audit key's current generation is read again, and a
/// new sealer taken if it is another. A sealer kept for good sealed every
/// record after a rotation under the generation the rotation retired.
pub struct KeyRingCipher {
    ring: Arc<KeyRing>,
    sealer: Mutex<Option<(u64, Sealer)>>,
    beacon_key: Arc<Dek>,
}

impl KeyRingCipher {
    /// Over `ring`, provisioning the audit key and its beacon key if it has
    /// none.
    pub fn new(ring: Arc<KeyRing>, now_ms: u64) -> Result<Self, KeyError> {
        ring.provision(AUDIT_KEY_REALM, now_ms)?;
        let beacon_key = ring.stable_key(AUDIT_KEY_REALM, now_ms)?;
        Ok(KeyRingCipher {
            ring,
            sealer: Mutex::new(None),
            beacon_key,
        })
    }

    /// Over the audit keys `ring` already holds, creating nothing — for a
    /// verifier, which must not write to the key table it reads.
    pub fn existing(ring: Arc<KeyRing>) -> Result<Self, KeyError> {
        let beacon_key = ring.key(KeyId::new(AUDIT_KEY_REALM, STABLE_EPOCH))?;
        // The payload key too: a verifier that cannot open a rotation record
        // cannot say whether the chain's start is named.
        ring.current_epoch(AUDIT_KEY_REALM)?;
        Ok(KeyRingCipher {
            ring,
            sealer: Mutex::new(None),
            beacon_key,
        })
    }
}

impl AuditCipher for KeyRingCipher {
    fn seal(&self, plain: &[u8], binding: &[u8]) -> Result<Vec<u8>, KeyError> {
        let mut s = self.sealer.lock().unwrap_or_else(|e| e.into_inner());
        // Read before the generation is: a rotation that lands after this
        // moves the count again, and the next record looks again.
        let changes = self.ring.key_changes();
        let current = match s.as_mut() {
            Some((at, sealer)) if *at == changes => Some(sealer.key_id().epoch),
            // Some key changed: one table read says whether it was this one.
            Some((at, sealer)) => {
                let epoch = self.ring.current_epoch(AUDIT_KEY_REALM)?;
                (epoch == sealer.key_id().epoch).then(|| {
                    *at = changes;
                    epoch
                })
            }
            None => None,
        };
        if current.is_none() {
            *s = Some((changes, self.ring.sealer(AUDIT_KEY_REALM)?));
        }
        let (_, sealer) = s.as_mut().expect("just set");
        Ok(sealer
            .seal_bound(&engram_crypto::Secret::new(plain.to_vec()), binding)
            .into_vec())
    }

    fn open(&self, sealed: &[u8], binding: &[u8]) -> Result<Vec<u8>, AuditError> {
        match self.ring.open(AUDIT_KEY_REALM, sealed, binding) {
            Ok(OpenOutcome::Opened(s)) => Ok(s.expose().to_vec()),
            Ok(OpenOutcome::Shredded(_)) => Err(AuditError::Shredded),
            Ok(OpenOutcome::Refused) => Err(AuditError::Refused),
            Err(e) => Err(AuditError::Key(e)),
        }
    }

    fn keyed_hash(&self, domain: &[u8], data: &[u8]) -> Result<[u8; 32], KeyError> {
        Ok(self.beacon_key.keyed_hash(domain, data))
    }
}

/// What [`AuditLog::rotate_exported`] did.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Rotation {
    /// The entries it dropped.
    pub dropped: u64,
    /// What it dropped that a target was not sent: the target's place, the
    /// first record, and the first one kept after them.
    pub lost: Vec<(u32, u64, u64)>,
    /// The bytes of the chain still kept past their retention with some
    /// target waiting for them, or a legal hold keeping them from going at
    /// the bound: more than the bound only under a hold.
    pub unsent_bytes: u64,
    /// Why the beacon that follows a rotation could not be published, where
    /// it could not. The rotation was made: what it dropped is gone.
    pub unattested: Option<AuditError>,
}

/// What `e` takes of the chain's file: its number, its routing header, its
/// length, its sealed payload and its hash.
pub fn stored_bytes(e: &Entry) -> u64 {
    (8 + engram_log::HEADER_LEN + 4 + e.payload.len() + 32) as u64
}

/// Why the audit log refused.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AuditError {
    /// The audit key could not be used — the log refuses rather than write
    /// plaintext.
    Key(KeyError),
    /// A payload did not open under the audit key: tampered or misplaced.
    Refused,
    /// The audit key's generation was destroyed.
    Shredded,
    /// The payload opened but is not a record this build wrote.
    Malformed,
    /// The entry is no longer retained.
    NotRetained(u64),
    /// A file operation failed.
    Io(String),
    /// A beacon older than the latest was offered: discovery never rewinds.
    BeaconRewind {
        /// The latest published.
        latest: u64,
        /// The one refused.
        offered: u64,
    },
    /// The subject table refused.
    Subjects(SubjectsError),
    /// A record in the chain file fails its chain check and more of the
    /// chain follows it: damaged or tampered with, not torn by a crash.
    /// Nothing in the file was changed.
    Broken {
        /// The sequence the first failing record should have carried.
        seq: u64,
        /// Its byte offset in the file.
        offset: u64,
    },
    /// The chain file starts after genesis, and no rotation or quarantine
    /// record in it names that start: a prefix was dropped.
    Unanchored {
        /// Where the file's chain starts.
        first_seq: u64,
    },
    /// The chain does not stand against its beacons: shorter than, or
    /// different from, what was attested; attested by a beacon that does not
    /// authenticate; or not attested at all though it holds records.
    Beacon(BeaconCheck),
    /// The beacon file's latest line is not a beacon.
    BeaconUnreadable(String),
}

impl std::fmt::Display for AuditError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            AuditError::Key(e) => write!(f, "the audit key is unavailable: {e}"),
            AuditError::Refused => f.write_str("an audit payload did not open under the audit key"),
            AuditError::Shredded => f.write_str("the audit key's generation was destroyed"),
            AuditError::Malformed => f.write_str("an audit payload is not a record this build wrote"),
            AuditError::NotRetained(s) => write!(f, "audit entry {s} is no longer retained"),
            AuditError::Io(e) => write!(f, "audit I/O: {e}"),
            AuditError::BeaconRewind { latest, offered } => write!(
                f,
                "refusing a beacon at {offered}: the latest is at {latest}, and discovery never rewinds"
            ),
            AuditError::Subjects(e) => write!(f, "the subject table refused: {e:?}"),
            AuditError::Broken { seq, offset } => write!(
                f,
                "the audit chain breaks at record {seq} (byte {offset}) and more of it follows: \
                 it was damaged or tampered with, not torn by a crash"
            ),
            AuditError::Unanchored { first_seq } => write!(
                f,
                "the audit chain starts at record {first_seq}, and no rotation record in it \
                 names that start: a prefix of it was dropped"
            ),
            AuditError::Beacon(BeaconCheck::Truncated { attested, found }) => write!(
                f,
                "the audit chain holds {found} entries but its beacon attests {attested}: it \
                 was truncated"
            ),
            AuditError::Beacon(BeaconCheck::Diverged { seq }) => write!(
                f,
                "the audit chain's entry {seq} is not the one its beacon attests: it was rewritten"
            ),
            AuditError::Beacon(BeaconCheck::Forged { len }) => write!(
                f,
                "the latest beacon (at {len} entries) does not authenticate under the audit \
                 key: it was forged or damaged"
            ),
            AuditError::Beacon(BeaconCheck::NoBeacon) => f.write_str(
                "the audit chain holds records and there is no beacon for it: the beacons \
                 were deleted or moved",
            ),
            AuditError::Beacon(BeaconCheck::Consistent) => {
                f.write_str("the audit chain stands against its beacon")
            }
            AuditError::Beacon(BeaconCheck::Rewound { highest, latest }) => write!(
                f,
                "the beacon file's last beacon attests {latest} entries and one before it \
                 attests {highest}: an older beacon was put back at its end, rolling the \
                 attestation back"
            ),
            AuditError::Beacon(BeaconCheck::Unreadable) => f.write_str(
                "the beacon file's latest line is not a beacon, so it does not authenticate \
                 under the audit key",
            ),
            AuditError::BeaconUnreadable(line) => write!(
                f,
                "the beacon file's latest line is not a beacon, so it does not authenticate \
                 under the audit key: {line:?}"
            ),
        }
    }
}

impl std::error::Error for AuditError {}

/// An externally attested chain head: the chain had `len` entries and this
/// head. A chain alone cannot detect TRUNCATION — a prefix of a valid chain
/// is valid — so beacons are published to a separate tier or filesystem, and
/// the chain is checked against the latest.
///
/// **Keyed.** A chain's length and head are public — anyone who can read the
/// chain can compute them — so a beacon that were only those two could be
/// written by whoever cut the chain, for the chain they left. Each beacon
/// carries a MAC under the audit key's stable generation, and the server
/// trusts none that does not authenticate. Verifying the CHAIN still needs no
/// key; verifying that a beacon is the server's does.
///
/// **What the MAC does not stop.** Every beacon the server ever published
/// stays authentic. One put back at the end of the store is caught — beacons
/// are only ever published in order, so a last beacon that attests less than
/// one before it is [`BeaconCheck::Rewound`] — but a store cut back to an
/// earlier beacon, with the chain cut to match, leaves nothing to see. The
/// store therefore belongs where the chain's writer cannot truncate or
/// rewrite it: storage that only appends, or another host that allows
/// nothing else — not merely another filesystem.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Beacon {
    /// Entries the chain held.
    pub len: u64,
    /// Its head.
    pub head: [u8; 32],
    /// `HMAC(len ‖ head)` under the audit key — `None` for a line that
    /// carries none, which never authenticates.
    pub mac: Option<[u8; 32]>,
}

/// The domain a beacon's MAC is computed under.
const BEACON_DOMAIN: &[u8] = b"engram-audit-beacon-v1";

fn beacon_body(len: u64, head: &[u8; 32]) -> [u8; 40] {
    let mut b = [0u8; 40];
    b[..8].copy_from_slice(&len.to_be_bytes());
    b[8..].copy_from_slice(head);
    b
}

/// Equal, without an early exit on the first differing byte.
fn same(a: &[u8; 32], b: &[u8; 32]) -> bool {
    a.iter().zip(b).fold(0u8, |d, (x, y)| d | (x ^ y)) == 0
}

/// Whether `b` is a beacon the holder of the audit key published.
fn authentic(cipher: &dyn AuditCipher, b: &Beacon) -> Result<bool, AuditError> {
    let Some(mac) = b.mac else {
        return Ok(false);
    };
    let want = cipher
        .keyed_hash(BEACON_DOMAIN, &beacon_body(b.len, &b.head))
        .map_err(AuditError::Key)?;
    Ok(same(&mac, &want))
}

/// Where beacons are published.
pub trait BeaconStore: Send {
    /// Publish. Refuses one older than the latest.
    fn publish(&mut self, b: Beacon) -> Result<(), AuditError>;
    /// The latest published.
    fn latest(&self) -> Result<Option<Beacon>, AuditError>;
    /// Every beacon published, oldest first, handed to `each` — the whole
    /// store read once, where [`BeaconStore::latest`] reads only its end.
    /// The open reads it to refuse a store rolled back to an older beacon,
    /// and a quarantine to resume above the highest; publishing never needs
    /// it. By default, the latest alone: a store that keeps only that has no
    /// history to roll back.
    fn each(&self, each: &mut dyn FnMut(&Beacon)) -> Result<(), AuditError> {
        if let Some(b) = self.latest()? {
            each(&b);
        }
        Ok(())
    }
    /// Move every published beacon aside, so the next one published starts
    /// afresh — a quarantine's, when the beacons it found do not
    /// authenticate. Returns where they went, when that has a name.
    fn set_aside(&mut self, suffix: &str) -> Result<Option<String>, AuditError>;
}

/// Beacons in memory — tests and the simulation.
#[derive(Debug, Default, Clone)]
pub struct MemoryBeacons {
    all: Vec<Beacon>,
}

impl BeaconStore for MemoryBeacons {
    fn publish(&mut self, b: Beacon) -> Result<(), AuditError> {
        if let Some(l) = self.all.last() {
            if b.len < l.len {
                return Err(AuditError::BeaconRewind {
                    latest: l.len,
                    offered: b.len,
                });
            }
        }
        self.all.push(b);
        Ok(())
    }
    fn latest(&self) -> Result<Option<Beacon>, AuditError> {
        Ok(self.all.last().copied())
    }
    fn each(&self, each: &mut dyn FnMut(&Beacon)) -> Result<(), AuditError> {
        self.all.iter().for_each(each);
        Ok(())
    }
    fn set_aside(&mut self, _suffix: &str) -> Result<Option<String>, AuditError> {
        self.all.clear();
        Ok(None)
    }
}

/// Beacons appended to a file, which belongs on a different filesystem from
/// the chain — a disk that loses both loses the evidence of its own loss —
/// and, against a writer who can reach both, on storage that only appends:
/// whoever can cut this file back can cut the chain to match (see
/// [`Beacon`]).
pub struct FileBeacons {
    path: PathBuf,
}

impl FileBeacons {
    /// Beacons at `path`.
    pub fn new(path: impl Into<PathBuf>) -> Self {
        FileBeacons { path: path.into() }
    }
}

fn hex32(s: &str) -> Option<[u8; 32]> {
    if s.len() != 64 || !s.is_ascii() {
        return None;
    }
    let mut out = [0u8; 32];
    for (i, b) in out.iter_mut().enumerate() {
        *b = u8::from_str_radix(&s[2 * i..2 * i + 2], 16).ok()?;
    }
    Some(out)
}

fn hex_of(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

impl FileBeacons {
    /// The file's last `window` bytes and where they start — `None` when there
    /// is no file. A beacon is published every hundred records and every
    /// minute, so the file only grows; what is read of it is its end.
    fn tail(&self, window: u64) -> Result<Option<(u64, Vec<u8>)>, AuditError> {
        use std::io::{Read, Seek, SeekFrom};
        let io = |e: std::io::Error| AuditError::Io(e.to_string());
        let mut f = match std::fs::File::open(&self.path) {
            Ok(f) => f,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(io(e)),
        };
        let from = f.metadata().map_err(io)?.len().saturating_sub(window);
        f.seek(SeekFrom::Start(from)).map_err(io)?;
        let mut bytes = Vec::new();
        f.read_to_end(&mut bytes).map_err(io)?;
        Ok(Some((from, bytes)))
    }
}

/// The last complete, non-blank line of `bytes`, which start at byte `from`
/// of the file: `Ok(None)` when there is none, `Err(())` when the window may
/// have cut the line short and a larger one is needed. What follows the last
/// newline is a publish a crash tore, and is not a line.
fn last_line(bytes: &[u8], from: u64) -> Result<Option<&[u8]>, ()> {
    let Some(end) = bytes.iter().rposition(|b| *b == b'\n') else {
        return if from == 0 { Ok(None) } else { Err(()) };
    };
    let mut rest = &bytes[..end];
    loop {
        let start = rest.iter().rposition(|b| *b == b'\n').map_or(0, |i| i + 1);
        if start == 0 && from > 0 {
            return Err(());
        }
        let line = &rest[start..];
        if !line.iter().all(u8::is_ascii_whitespace) {
            return Ok(Some(line));
        }
        if start == 0 {
            return Ok(None);
        }
        rest = &rest[..start - 1];
    }
}

/// The longest line [`FileBeacons::each`] reads as a beacon: a length of at
/// most twenty digits, a head and a MAC of 64 hex digits each, two spaces and
/// a carriage return fit in far less. A longer line is not a beacon, and is
/// not held in memory to find that out.
const LONGEST_BEACON_LINE: usize = 256;

/// One line of a beacon file — `len head [mac]`, hex, space-separated — or
/// `None` when it is not a beacon.
fn parse_line(line: &str) -> Option<Beacon> {
    let mut it = line.trim_end_matches('\r').split(' ');
    match (it.next(), it.next(), it.next(), it.next()) {
        (Some(len), Some(head), mac, None) => {
            match (len.parse::<u64>().ok(), hex32(head), mac.map(hex32)) {
                (Some(len), Some(head), None) => Some(Beacon {
                    len,
                    head,
                    mac: None,
                }),
                (Some(len), Some(head), Some(Some(mac))) => Some(Beacon {
                    len,
                    head,
                    mac: Some(mac),
                }),
                _ => None,
            }
        }
        _ => None,
    }
}

impl BeaconStore for FileBeacons {
    fn publish(&mut self, b: Beacon) -> Result<(), AuditError> {
        if let Some(l) = self.latest()? {
            if b.len < l.len {
                return Err(AuditError::BeaconRewind {
                    latest: l.len,
                    offered: b.len,
                });
            }
        }
        use std::io::Write;
        let io = |e: std::io::Error| AuditError::Io(e.to_string());
        let mac = b.mac.map_or_else(String::new, |m| hex_of(&m));
        // A line a crash tore mid-publish is closed off first, so it stays a
        // line of its own — never the start of this one.
        let torn = self
            .tail(1)?
            .is_some_and(|(_, t)| t.last().is_some_and(|b| *b != b'\n'));
        let line = format!(
            "{}{} {} {mac}\n",
            if torn { "\n" } else { "" },
            b.len,
            hex_of(&b.head)
        );
        let created = !self.path.exists();
        let mut f = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(&self.path)
            .map_err(io)?;
        f.write_all(line.as_bytes()).map_err(io)?;
        f.sync_all().map_err(io)?;
        // The file's first beacon made a name in its directory, durable only
        // once the directory is synced (remediation plan M18): a power loss
        // that took the file back would leave the chain unattested.
        if created {
            engram_log::sync_parent_dir(&self.path).map_err(io)?;
        }
        Ok(())
    }

    /// The LAST COMPLETE line. A final line with no newline is a publish a
    /// crash tore, and is not trusted; a complete line that is not a beacon
    /// refuses, rather than being skipped for an older one.
    fn latest(&self) -> Result<Option<Beacon>, AuditError> {
        let mut window = 4096u64;
        let bytes = loop {
            let Some((from, bytes)) = self.tail(window)? else {
                return Ok(None);
            };
            match last_line(&bytes, from) {
                Ok(None) => return Ok(None),
                Ok(Some(line)) => break line.to_vec(),
                Err(()) => window = window.saturating_mul(16),
            }
        };
        let line = String::from_utf8_lossy(&bytes);
        let line = line.trim_end_matches('\r');
        parse_line(line)
            .map(Some)
            .ok_or_else(|| AuditError::BeaconUnreadable(line.chars().take(200).collect()))
    }

    /// Every complete line that is a beacon, in file order, streamed: the
    /// file only grows, by a line every hundred records and every minute, so
    /// it is never held whole. A line that is not a beacon — a publish a
    /// crash tore, closed off by the next — is passed over, as is a final
    /// line with no newline.
    fn each(&self, each: &mut dyn FnMut(&Beacon)) -> Result<(), AuditError> {
        use std::io::Read;
        let io = |e: std::io::Error| AuditError::Io(e.to_string());
        let mut f = match std::fs::File::open(&self.path) {
            Ok(f) => f,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
            Err(e) => return Err(io(e)),
        };
        let mut chunk = vec![0u8; 64 << 10];
        let mut line = Vec::with_capacity(LONGEST_BEACON_LINE);
        let mut overlong = false;
        loop {
            let n = match f.read(&mut chunk) {
                Ok(0) => return Ok(()),
                Ok(n) => n,
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                Err(e) => return Err(io(e)),
            };
            for &b in &chunk[..n] {
                if b == b'\n' {
                    if !overlong {
                        if let Some(beacon) = parse_line(&String::from_utf8_lossy(&line)) {
                            each(&beacon);
                        }
                    }
                    line.clear();
                    overlong = false;
                } else if line.len() < LONGEST_BEACON_LINE {
                    line.push(b);
                } else {
                    overlong = true;
                }
            }
        }
    }

    fn set_aside(&mut self, suffix: &str) -> Result<Option<String>, AuditError> {
        let Some(name) = self.path.file_name() else {
            return Ok(None);
        };
        let to = self
            .path
            .with_file_name(format!("{}.{suffix}", name.to_string_lossy()));
        match std::fs::rename(&self.path, &to) {
            Ok(()) => {}
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(AuditError::Io(e.to_string())),
        }
        // Set aside durably, before the new chain's first beacon is published
        // where these stood: a power loss must not put them back (M18).
        engram_log::sync_parent_dir(&to).map_err(|e| AuditError::Io(e.to_string()))?;
        Ok(Some(to.display().to_string()))
    }
}

/// What checking a chain against a beacon found.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BeaconCheck {
    /// The chain extends the beacon.
    Consistent,
    /// The chain is SHORTER than a beacon says it was: truncated.
    Truncated {
        /// What the beacon attested.
        attested: u64,
        /// What the chain holds.
        found: u64,
    },
    /// The chain's entry at the beacon's point has another hash: rewritten.
    Diverged {
        /// The entry.
        seq: u64,
    },
    /// The latest beacon does not authenticate under the audit key: someone
    /// without it wrote the beacon, or it was damaged.
    Forged {
        /// The length it claims.
        len: u64,
    },
    /// No beacon has been published.
    NoBeacon,
    /// The beacon file's last beacon attests fewer entries than one before
    /// it. Beacons are only ever published in order, so an older one was put
    /// back at the end of the file — every beacon the server published stays
    /// authentic — to roll the attestation back to a chain cut to match.
    Rewound {
        /// The most any beacon before the last attests.
        highest: u64,
        /// What the last attests.
        latest: u64,
    },
    /// The beacon file's last complete line is not a beacon at all, so
    /// nothing attests the chain.
    Unreadable,
}

/// How long each class is kept.
#[derive(Debug, Clone)]
pub struct Retention {
    /// The default, for classes not listed.
    pub default_ms: u64,
    /// Per class.
    pub per_class: BTreeMap<EventClass, u64>,
}

impl Default for Retention {
    /// A year for everything.
    fn default() -> Self {
        Retention {
            default_ms: 365 * 24 * 3600 * 1000,
            per_class: BTreeMap::new(),
        }
    }
}

impl Retention {
    fn of(&self, c: EventClass) -> u64 {
        self.per_class.get(&c).copied().unwrap_or(self.default_ms)
    }
}

/// How long a chain that has advanced may go without a beacon, unless
/// [`AuditLog::with_beacon_interval_ms`] says otherwise: the audit thread
/// calls [`AuditLog::tick`] with the time, and a beacon follows within this
/// of the chain advancing, however quiet the server.
pub const BEACON_INTERVAL_MS: u64 = 60_000;

/// The audit log. One per process, owned by one thread.
pub struct AuditLog {
    chain: CommitLog,
    cipher: Arc<dyn AuditCipher>,
    rng: Arc<dyn KeyRng>,
    subjects: Subjects,
    retention: Retention,
    holds: BTreeSet<Realm>,
    beacons: Box<dyn BeaconStore>,
    beacon_every: u64,
    /// How long the chain may go advanced and unattested: the clock's
    /// beacon ([`AuditLog::tick`]) comes this long after the last.
    beacon_interval_ms: u64,
    since_beacon: u64,
    /// The chain length the latest beacon attests.
    beaconed_len: u64,
    /// The chain length its last fsync reached ([`AuditLog::durable_len`]).
    durable_len: u64,
    /// The chain length just past the last record of parties the subject
    /// table let go ([`AuditLog::let_go_durable`]).
    let_go_to: u64,
    /// Beacons this log has published ([`AuditLog::beacons_published`]).
    beacons_published: u64,
    /// When the timer last came due — `None` until the first tick starts it.
    timer_ms: Option<u64>,
    /// Lazy events reported dropped and not yet on a record: the next record
    /// appended carries them ([`AuditLog::report_dropped`]).
    dropped: Option<Dropped>,
    /// The time of the latest record appended: what a record of parties let
    /// go is dated, the log having no clock of its own.
    latest_ms: u64,
}

/// Who acted, before pseudonymisation.
#[derive(Debug, Clone, Copy)]
pub struct Actor<'a> {
    /// The realm the principal acted in, which its pseudonym is of.
    pub realm: Realm,
    /// Its issuer.
    pub issuer: &'a str,
    /// Its subject.
    pub subject: &'a str,
}

fn binding(seq: u64, header: &RoutingHeader) -> Vec<u8> {
    let mut b = Vec::with_capacity(8 + engram_log::HEADER_LEN);
    b.extend_from_slice(&seq.to_be_bytes());
    b.extend_from_slice(&header.encode());
    b
}

impl AuditLog {
    /// An in-memory log (tests and the simulation), publishing a beacon at
    /// the first sync after every `beacon_every` records.
    pub fn in_memory(
        cipher: Arc<dyn AuditCipher>,
        rng: Arc<dyn KeyRng>,
        retention: Retention,
        beacons: Box<dyn BeaconStore>,
        beacon_every: u64,
    ) -> Self {
        AuditLog {
            chain: CommitLog::new(),
            cipher,
            rng,
            subjects: Subjects::new(),
            retention,
            holds: BTreeSet::new(),
            beacons,
            beacon_every: beacon_every.max(1),
            beacon_interval_ms: BEACON_INTERVAL_MS,
            since_beacon: 0,
            beaconed_len: 0,
            durable_len: 0,
            let_go_to: 0,
            beacons_published: 0,
            timer_ms: None,
            dropped: None,
            latest_ms: 0,
        }
    }

    /// A durable log over the write-ahead file at `wal`, refusing any chain
    /// that does not stand:
    ///
    /// - a record that fails its chain check with more of the chain after it
    ///   ([`AuditError::Broken`]) — only a torn final record, the shape a
    ///   crash mid-append leaves, is discarded;
    /// - a start after genesis that no rotation or quarantine record names
    ///   ([`AuditError::Unanchored`]);
    /// - a chain shorter than, or different from, its latest beacon; a latest
    ///   beacon that does not authenticate; a store whose latest beacon
    ///   attests less than one before it, rolled back; or records with no
    ///   beacon at all ([`AuditError::Beacon`]);
    /// - a beacon store whose latest line is not a beacon
    ///   ([`AuditError::BeaconUnreadable`]).
    ///
    /// Every check runs over a READ of the file, before it is opened for
    /// writing: a refused chain is left byte for byte as it was found, which
    /// is the evidence the operator needs. A new chain publishes its first
    /// beacon as it is created.
    pub fn open(
        wal: &Path,
        cipher: Arc<dyn AuditCipher>,
        rng: Arc<dyn KeyRng>,
        retention: Retention,
        beacons: Box<dyn BeaconStore>,
        beacon_every: u64,
    ) -> Result<Self, AuditError> {
        let (anchor, entries) = match Wal::scan_file(wal) {
            Ok(scan) => {
                if let WalTail::Broken { seq, offset } = scan.tail {
                    counted!("audit.broken chains refused");
                    return Err(AuditError::Broken { seq, offset });
                }
                (scan.anchor, scan.entries)
            }
            Err(WalError::Io(e)) if e.kind() == std::io::ErrorKind::NotFound => {
                (WalAnchor::genesis(), Vec::new())
            }
            Err(e) => return Err(wal_error(e)),
        };
        let mut log = Self::in_memory(cipher, rng, retention, beacons, beacon_every);
        log.chain.seed_anchor(anchor);
        let kept = entries.len();
        for e in entries {
            log.chain.append(e.header, e.payload);
        }
        let latest = log.beacons.latest()?;
        match judge(&log.chain, Some(log.cipher.as_ref()), log.beacons.as_ref(), latest)? {
            BeaconCheck::Consistent => {}
            BeaconCheck::NoBeacon if log.chain.is_empty() => {}
            refused => return Err(AuditError::Beacon(refused)),
        }
        if !anchor_named(&log.chain, log.cipher.as_ref(), anchor)? {
            return Err(AuditError::Unanchored {
                first_seq: anchor.first_seq,
            });
        }
        // Only now is the file opened for writing, and a torn final record
        // discarded. The strict open classifies again: a file changed since
        // the read above refuses rather than being truncated.
        let (_, replayed, sink) = Wal::open_strict(wal).map_err(wal_error)?;
        if replayed.len() != kept {
            return Err(AuditError::Io(format!(
                "{} changed while it was being opened",
                wal.display()
            )));
        }
        log.chain.attach_sink(sink);
        // What the file held as it was read is what the disk holds.
        log.durable_len = log.chain.len();
        match latest {
            Some(b) => log.beaconed_len = b.len,
            None => {
                log.beacon()?;
            }
        }
        Ok(log)
    }

    /// Set a chain the server refuses aside, and start a new one in its place
    /// — the operator's explicit act, and itself recorded.
    ///
    /// The refused chain keeps every byte, under
    /// `<name>.quarantined-<at_ms>` beside the new one. The new chain
    /// continues from the last record that verified: it is anchored at that
    /// record's hash, and its first record ([`AuditEvent::Quarantined`])
    /// names the refused file, where it broke, that hash, and where the new
    /// chain resumes — no lower than `resume_floor`, the highest authentic
    /// beacon (not merely the last, which a rollback may have put back) or
    /// the records that verified, so no sequence number already attested or
    /// exported is used twice. The new chain is complete on disk before the
    /// old one moves, and takes its name in one rename: at every instant the
    /// path holds one whole chain or the other. Beacons that do not stand —
    /// a latest that does not authenticate or is not a beacon at all, or a
    /// store rolled back — are set aside with the chain they came with.
    ///
    /// A chain that is missing — deleted from under its beacons, which the
    /// open refuses as cut to nothing — is quarantined too, with nothing to
    /// set aside: the new chain continues from the head the highest authentic
    /// beacon attests, and its first record says the chain was missing. It
    /// takes the name by a link, which refuses, naming it, a chain that has
    /// appeared there since it was judged missing, rather than replace it.
    #[allow(clippy::too_many_arguments)]
    pub fn quarantine(
        wal: &Path,
        cipher: Arc<dyn AuditCipher>,
        rng: Arc<dyn KeyRng>,
        retention: Retention,
        mut beacons: Box<dyn BeaconStore>,
        beacon_every: u64,
        at_ms: u64,
        resume_floor: u64,
    ) -> Result<(AuditLog, Quarantine), AuditError> {
        let found = scan_if_there(wal)?;
        let missing = found.is_none();
        let scan = found.unwrap_or_else(empty_scan);
        let good_len = scan.anchor.first_seq + scan.entries.len() as u64;
        let broken = match scan.tail {
            WalTail::Broken { seq, offset } => Some((seq, offset)),
            WalTail::Clean | WalTail::Torn { .. } => None,
        };
        // Every authentic beacon bounds where the new chain may resume; the
        // store stands only if its latest line is an authentic beacon that no
        // beacon before it attests more than.
        let (mut highest, mut attested, mut refused) = (0u64, None::<Beacon>, None);
        beacons.each(&mut |b| {
            highest = highest.max(b.len);
            match authentic(cipher.as_ref(), b) {
                Ok(true) if attested.is_none_or(|a| b.len >= a.len) => attested = Some(*b),
                Ok(_) => {}
                Err(e) => refused = Some(e),
            }
        })?;
        if let Some(e) = refused {
            return Err(e);
        }
        let beacons_stand = match beacons.latest() {
            Ok(None) => true,
            Ok(Some(b)) => authentic(cipher.as_ref(), &b)? && highest <= b.len,
            Err(_) => false,
        };
        // A chain that is there continues from its last record that verified;
        // one that is not, from the last head anything attests of it.
        let last_good_hash = match (scan.entries.last(), attested) {
            (Some(e), _) => e.hash,
            (None, Some(b)) if missing => b.head,
            (None, _) => scan.anchor.prev_hash,
        };
        let known = good_len.max(attested.map_or(0, |b| b.len));
        let resumes_at = known.max(resume_floor);
        let name = wal
            .file_name()
            .map(|n| n.to_string_lossy().to_string())
            .ok_or_else(|| AuditError::Io(format!("{}: not a file", wal.display())))?;
        let moved_to = wal.with_file_name(format!("{name}.quarantined-{at_ms}"));
        if !missing && moved_to.exists() {
            return Err(AuditError::Io(format!("{} already exists", moved_to.display())));
        }
        let io = |e: std::io::Error| AuditError::Io(e.to_string());
        // A staged chain left by an attempt that did not finish, or the
        // second name a quarantine of a missing chain left on the chain it
        // published: removing it takes no chain from the name it is live
        // under, and it goes before a new chain is staged there.
        let staged = wal.with_file_name(format!("{name}.quarantine"));
        match std::fs::remove_file(&staged) {
            Err(e) if e.kind() != std::io::ErrorKind::NotFound => return Err(io(e)),
            _ => {}
        }
        let anchor = WalAnchor {
            first_seq: resumes_at,
            prev_hash: last_good_hash,
        };
        let first = {
            let mut log = Self::in_memory(
                Arc::clone(&cipher),
                Arc::clone(&rng),
                retention.clone(),
                Box::new(MemoryBeacons::default()),
                beacon_every,
            );
            log.chain.seed_anchor(anchor);
            log.chain
                .attach_sink(Wal::create_anchored(&staged, anchor).map_err(wal_error)?);
            log.record(
                at_ms,
                engram_store_system_realm(),
                None,
                None,
                AuditEvent::Quarantined {
                    // A missing chain is named as it was, since nothing of
                    // it was set aside under another name.
                    file: if missing { name.clone() } else { format!("{name}.quarantined-{at_ms}") },
                    broken,
                    last_good_hash,
                    resumes_at,
                    missing,
                },
            )?;
            if resumes_at > known {
                log.record(
                    at_ms,
                    engram_store_system_realm(),
                    None,
                    None,
                    AuditEvent::NumbersSkipped {
                        from: known,
                        below: resumes_at,
                    },
                )?;
            }
            (log.chain.len(), log.chain.head())
        };
        if missing {
            // Judged missing above; a chain that has appeared since is not
            // one this quarantine looked at, and a rename would replace it.
            // A link takes the name only while it is free, in the one call
            // that checks it.
            match std::fs::hard_link(&staged, wal) {
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
                    let _ = std::fs::remove_file(&staged);
                    return Err(AuditError::Io(format!("{} appeared while it was being quarantined", wal.display())));
                }
                linked => linked.map_err(io)?,
            }
            // Now a second name for the new chain; one left by a failure
            // here, or a crash, is removed as the next attempt starts.
            let _ = std::fs::remove_file(&staged);
        } else {
            std::fs::hard_link(wal, &moved_to).map_err(io)?;
            std::fs::rename(&staged, wal).map_err(io)?;
        }
        engram_log::sync_parent_dir(wal).map_err(io)?;
        counted!("audit.chains quarantined");
        let beacons_set_aside = if beacons_stand {
            None
        } else {
            beacons.set_aside(&format!("quarantined-{at_ms}"))?
        };
        // The new chain's first beacon attests more than any authentic beacon
        // before it, so it never rewinds.
        let (len, head) = first;
        let mac = cipher
            .keyed_hash(BEACON_DOMAIN, &beacon_body(len, &head))
            .map_err(AuditError::Key)?;
        beacons.publish(Beacon {
            len,
            head,
            mac: Some(mac),
        })?;
        let log = Self::open(wal, cipher, rng, retention, beacons, beacon_every)?;
        Ok((
            log,
            Quarantine {
                moved_to: (!missing).then_some(moved_to),
                broken,
                last_good_hash,
                resumes_at,
                skipped_from: (resumes_at > known).then_some(known),
                beacons_set_aside,
            },
        ))
    }

    /// Use `subjects` as the pseudonym table (restored from its sealed file).
    pub fn with_subjects(mut self, subjects: Subjects) -> Self {
        self.subjects = subjects;
        self
    }

    /// Beacon a chain that has advanced every `ms` milliseconds of the clock
    /// [`AuditLog::tick`] is given, in place of [`BEACON_INTERVAL_MS`]: how
    /// much of the chain's end a kill or a crash, which publishes no beacon,
    /// can leave unattested. At least a millisecond.
    pub fn with_beacon_interval_ms(mut self, ms: u64) -> Self {
        self.beacon_interval_ms = ms.max(1);
        self
    }

    /// Append `event` and make it durable before returning: the caller may
    /// release whatever waits on it (a denial's reply, say) once this returns.
    pub fn record(
        &mut self,
        at_ms: u64,
        realm: Realm,
        actor: Option<Actor<'_>>,
        connection: Option<u64>,
        event: AuditEvent,
    ) -> Result<u64, AuditError> {
        let seq = self.append(at_ms, realm, actor, connection, event)?;
        self.sync()?;
        Ok(seq)
    }

    /// Append without the durability wait — for a batch, which [`AuditLog::sync`]
    /// then makes durable with one fsync.
    pub fn append(
        &mut self,
        at_ms: u64,
        realm: Realm,
        actor: Option<Actor<'_>>,
        connection: Option<u64>,
        event: AuditEvent,
    ) -> Result<u64, AuditError> {
        self.append_counted(at_ms, realm, actor, connection, event, 1)
    }

    /// [`AuditLog::append`] for a record standing for `count` events of its
    /// kind — a refusal repeated within its interval, counted into one record
    /// (remediation plan M28). A count below one is a count of one.
    ///
    /// The actor, and every [`Party`] the event names, are pseudonymised in
    /// the subject table before the record is sealed: the actor under the
    /// realm it acted in, a party under the record's — a session's opening's
    /// source held apart from what a login names ([`Held`]), and a claim
    /// beside the parties of the source it came from. What the table lets go
    /// for room is recorded by the next [`AuditLog::sync`].
    ///
    /// [`Party`]: crate::Party
    /// [`Held`]: crate::Held
    ///
    /// A write the chain's file refuses is [`AuditError::Io`], and so is
    /// every append once one has failed ([`AuditLog::sink_failed`]): the
    /// record is refused, never appended, and its caller goes on — the
    /// server's audit thread answers it refused and lives to refuse the next.
    pub fn append_counted(
        &mut self,
        at_ms: u64,
        realm: Realm,
        actor: Option<Actor<'_>>,
        connection: Option<u64>,
        event: AuditEvent,
        count: u64,
    ) -> Result<u64, AuditError> {
        // Refused before a pseudonym is made for a record that never will be.
        if let Some(why) = self.chain.sink_failed() {
            return Err(AuditError::Io(format!("the audit chain's file refuses every write: {why}")));
        }
        let pseudonym = match actor {
            Some(a) => Some(
                self.subjects
                    .pseudonym(a.realm, a.issuer, a.subject, self.rng.as_ref())
                    .map_err(AuditError::Subjects)?,
            ),
            None => None,
        };
        // So is every party the event names, under the record's realm — the
        // system realm's before authentication (remediation plan M31): the
        // chain holds their pseudonyms alone. A session's opening names its
        // source before its peer has sent a byte, so what it names is held
        // apart from what a login names, and never takes a login's place.
        let mut event = event;
        let held = match event {
            AuditEvent::SessionOpened { .. } => Held::BySession,
            _ => Held::ByLogin,
        };
        let from = event.source().and_then(|s| s.named()).map(|(_, address)| address.to_string());
        for party in event.parties_mut().into_iter().flatten() {
            party
                .pseudonymise(&mut self.subjects, realm, held, from.as_deref(), self.rng.as_ref())
                .map_err(AuditError::Subjects)?;
        }
        let class = event.class();
        let rec = AuditRecord {
            at_ms,
            realm,
            actor: pseudonym,
            connection,
            count: count.max(1),
            dropped: self.dropped,
            event,
        };
        let header = RoutingHeader {
            realm,
            namespace: AUDIT_NS,
            kind: class.kind(),
            // A per-subject scan is a partition scan — keyed on the RANDOM
            // pseudonym, so the plaintext header does not let anyone test a
            // guessed subject.
            partition: Partition(pseudonym.map_or(0, |p| {
                u32::from_be_bytes(p.0[..4].try_into().expect("4"))
            })),
            op: Op::Put,
            commit_ts: at_ms,
            // One record, one commit: it continues into no other.
            continues: false,
        };
        let seq = self.chain.len();
        let sealed = self
            .cipher
            .seal(&rec.encode(), &binding(seq, &header))
            .map_err(AuditError::Key)?;
        crash_point("audit.between_sealing_and_appending");
        self.chain
            .try_append(header, sealed)
            .map_err(|e| AuditError::Io(e.to_string()))?;
        // On the chain now: a record that could not be sealed or appended
        // leaves the loss for the next one to report.
        self.dropped = None;
        self.latest_ms = at_ms;
        counted!("audit.records");
        // Beaconed by the sync that makes it durable, once its count is due:
        // a beacon here, in the middle of a batch, cost the chain an fsync
        // of its own and the beacons another, every `beacon_every` records
        // of a batch that one fsync makes durable (L-1179).
        self.since_beacon += 1;
        Ok(seq)
    }

    /// Report `events` events dropped since record `since` — events the
    /// server could not hand the chain, for want of room, and that took no
    /// sequence number (remediation plan M34). The next record appended
    /// carries the report, so the loss is on the chain: a report not yet
    /// carried is added to, from the earlier of the two records.
    pub fn report_dropped(&mut self, events: u64, since: u64) {
        if events == 0 {
            return;
        }
        self.dropped = Some(match self.dropped {
            Some(d) => Dropped {
                events: d.events.saturating_add(events),
                since: d.since.min(since),
            },
            None => Dropped { events, since },
        });
    }

    /// The events reported dropped that no record carries yet
    /// ([`AuditLog::report_dropped`]).
    pub fn dropped(&self) -> Option<Dropped> {
        self.dropped
    }

    /// Make every appended record durable: one fsync for however many.
    ///
    /// The parties the subject table let go for room since the last sync are
    /// recorded first (remediation plan M31): one record for each realm that
    /// let any go, filed under it ([`AuditEvent::PartiesLetGo`]), so the loss
    /// is durable with the record that caused it, and a pseudonym that no
    /// longer resolves is never taken for an erased one.
    ///
    /// Once `beacon_every` records have been appended since the last beacon,
    /// the head they reach is beaconed after their fsync, before this
    /// returns: so whatever its caller is told is durable, all but fewer than
    /// `beacon_every` of the last records are attested, as when a beacon was
    /// published at every `beacon_every`th append — and a batch of thousands
    /// costs one fsync of the chain and one of the beacons, not two of each
    /// for every hundred of its records (L-1179). A beacon that cannot be
    /// published fails the sync: the records are on the disk, unattested,
    /// and the next sync publishes it again ([`AuditLog::durable_len`] says
    /// they are on the disk).
    pub fn sync(&mut self) -> Result<(), AuditError> {
        self.make_durable()?;
        if self.since_beacon >= self.beacon_every {
            self.publish_beacon()?;
        }
        Ok(())
    }

    /// [`AuditLog::sync`] without its beacon: the parties the subject table
    /// let go recorded first, as there, and every appended record made
    /// durable by one fsync, however many are owed a beacon. For a caller
    /// that needs the records on the disk while the beacons may be failing —
    /// the server's writer of the subject table, which writes an erasure
    /// only once its records are ([`AuditLog::durable_len`]): the beacon is
    /// the next sync's, or the clock's.
    pub fn make_durable(&mut self) -> Result<(), AuditError> {
        self.record_let_go()?;
        self.fsync_chain()
    }

    /// How much of the chain is on the disk: the length its last fsync
    /// reached, every record below it durable whether or not a beacon
    /// attests it. A sync fsyncs the chain before it publishes its beacon,
    /// so one whose beacon could not be published leaves its records below
    /// this; one that failed before its fsync — a record of what the subject
    /// table let go that could not be sealed, or a file that refused the
    /// fsync — leaves the records it was to make durable at or past it,
    /// where a crash may not keep them. The whole chain, as a durable log is
    /// opened.
    pub fn durable_len(&self) -> u64 {
        self.durable_len
    }

    /// The chain alone, fsynced: every record appended so far durable.
    fn fsync_chain(&mut self) -> Result<(), AuditError> {
        self.chain.sync().map_err(|e| AuditError::Io(e.to_string()))?;
        self.durable_len = self.chain.len();
        Ok(())
    }

    /// A record of the parties each realm let go, appended; a count no
    /// record took is handed back for the next sync.
    fn record_let_go(&mut self) -> Result<(), AuditError> {
        let mut let_go = self.subjects.take_let_go().into_iter();
        while let Some((realm, n)) = let_go.next() {
            if let Err(e) = self.append(self.latest_ms, realm, None, None, AuditEvent::parties_let_go(n)) {
                for (realm, n) in std::iter::once((realm, n)).chain(let_go) {
                    self.subjects.count_let_go(realm, n);
                }
                return Err(e);
            }
            self.let_go_to = self.chain.len();
        }
        Ok(())
    }

    /// Whether every party the subject table let go for room is on a record
    /// the disk holds (L-1820; remediation plan M31): no count waits for its
    /// record — a sync that failed before its records were appended hands
    /// one back — and the chain's fsync has reached the last record of
    /// them. The parties' files take a party out only then: written before,
    /// a crash left the records that name it naming a pseudonym that
    /// resolves to no one, with nothing on the record of why, as an erased
    /// one's would. [`AuditLog::make_durable`] makes it so, when the chain's
    /// file takes it.
    pub fn let_go_durable(&self) -> bool {
        !self.subjects.let_go_pending() && self.durable_len >= self.let_go_to
    }

    /// Why the chain's file refuses every write, once one write, flush or
    /// sync to it has failed: the first failure in its own words. `None`
    /// while it takes writes, and for a chain kept in memory.
    ///
    /// The file is fail-stop, as the data's write-ahead log is (they share
    /// its latch): a chain whose file refused one write takes no record
    /// again until it is opened afresh. A failed [`AuditLog::sync`] with
    /// this `None` was not a refusal of the file.
    pub fn sink_failed(&self) -> Option<&str> {
        self.chain.sink_failed()
    }

    /// Declare the chain's file failed, for `why`: every later append and
    /// sync is refused, exactly as after a write, flush or fsync the disk
    /// refused, and [`AuditLog::sink_failed`] says `why`. `false` for a chain
    /// kept in memory, which has nothing to refuse. There is no way back but
    /// opening the chain afresh.
    pub fn fail_sink(&mut self, why: &str) -> bool {
        self.chain.fail_sink(why)
    }

    /// Publish a beacon at the current head, keyed under the audit key.
    ///
    /// Beacons are published as a chain is created, by the first
    /// [`AuditLog::sync`] after every `beacon_every` records, by
    /// [`AuditLog::tick`] while the chain advances, and by
    /// [`AuditLog::beacon_if_advanced`] when the trail is stopped — by its
    /// owner closing it, as the server does on SIGTERM or SIGINT — so records
    /// cut from the end of the chain are caught unless they were never
    /// beaconed. A process killed or crashed publishes no last beacon, which
    /// bounds what can be cut unseen to the last beacon interval (a minute
    /// unless [`AuditLog::with_beacon_interval_ms`] set another) or the last
    /// `beacon_every` records made durable before it died.
    pub fn beacon(&mut self) -> Result<Beacon, AuditError> {
        // The chain alone: what the subject table let go is recorded by the
        // sync after a batch, once for all of it, not at every beacon within
        // it — which, every record, would double a flood's records.
        self.fsync_chain()?;
        self.publish_beacon()
    }

    /// [`AuditLog::beacon`] of a chain whose records are durable already.
    fn publish_beacon(&mut self) -> Result<Beacon, AuditError> {
        let (len, head) = (self.chain.len(), self.chain.head());
        let mac = self
            .cipher
            .keyed_hash(BEACON_DOMAIN, &beacon_body(len, &head))
            .map_err(AuditError::Key)?;
        let b = Beacon {
            len,
            head,
            mac: Some(mac),
        };
        self.beacons.publish(b)?;
        self.since_beacon = 0;
        self.beaconed_len = len;
        self.beacons_published += 1;
        counted!("audit.beacons published");
        Ok(b)
    }

    /// The beacons this log has published since it was opened, the one a new
    /// chain's opening publishes included: each one write and fsync of the
    /// beacon store beside the chain. One published by [`AuditLog::sync`] is paid in the
    /// sync, before its caller hears its records are durable; one published
    /// outside a sync — by [`AuditLog::tick`], a rotation, the stop, or a new
    /// chain's start — syncs the chain first. A failed publish is not
    /// counted.
    pub fn beacons_published(&self) -> u64 {
        self.beacons_published
    }

    /// The clock's beacon: when the beacon interval — [`BEACON_INTERVAL_MS`]
    /// unless [`AuditLog::with_beacon_interval_ms`] set another — has passed
    /// since the timer last came due and the chain advanced since the last
    /// beacon. The caller owns the clock — this crate has none — and calls it
    /// as often as it likes; the first call starts the timer.
    pub fn tick(&mut self, now_ms: u64) -> Result<Option<Beacon>, AuditError> {
        let Some(since) = self.timer_ms else {
            self.timer_ms = Some(now_ms);
            return Ok(None);
        };
        if now_ms.saturating_sub(since) < self.beacon_interval_ms {
            return Ok(None);
        }
        self.timer_ms = Some(now_ms);
        self.beacon_if_advanced()
    }

    /// A beacon when the chain holds records the latest beacon does not
    /// attest — the stop's, and the timer's.
    pub fn beacon_if_advanced(&mut self) -> Result<Option<Beacon>, AuditError> {
        if self.chain.len() > self.beaconed_len {
            return self.beacon().map(Some);
        }
        Ok(None)
    }

    /// Verify the chain. Needs NO key: the chain hashes the sealed payloads as
    /// they stand.
    pub fn verify(&self) -> ChainVerify {
        self.chain.verify()
    }

    /// Check the chain against the latest published beacon, which must
    /// authenticate under the audit key, and against every beacon before it
    /// for a rollback — a read of the whole store.
    pub fn check_beacon(&self) -> Result<BeaconCheck, AuditError> {
        let latest = self.beacons.latest()?;
        judge(&self.chain, Some(self.cipher.as_ref()), self.beacons.as_ref(), latest)
    }

    /// The record at `seq`, opened with the audit key.
    pub fn read(&self, seq: u64) -> Result<AuditRecord, AuditError> {
        let e = self
            .chain
            .tail(seq)
            .first()
            .filter(|e| e.seq == seq)
            .ok_or(AuditError::NotRetained(seq))?;
        open_entry(self.cipher.as_ref(), e)
    }

    /// Retained entries at or after `from` — the exporter's cursor read.
    pub fn entries_from(&self, from: u64) -> &[Entry] {
        self.chain.tail(from)
    }

    /// Entries appended so far, truncated ones included — the next sequence.
    pub fn len(&self) -> u64 {
        self.chain.len()
    }

    /// Whether nothing was ever appended.
    pub fn is_empty(&self) -> bool {
        self.chain.is_empty()
    }

    /// The first retained sequence number.
    pub fn first_retained(&self) -> u64 {
        self.chain.entries().first().map_or(self.chain.len(), |e| e.seq)
    }

    /// The realms under a legal hold as a restart finds them, in the
    /// catalogue that keeps them (remediation plan M35): held from the first
    /// rotation on, and not recorded again — the statement that placed each
    /// is on the record, before the catalogue kept it.
    pub fn with_holds(mut self, holds: impl IntoIterator<Item = Realm>) -> Self {
        self.holds.extend(holds);
        self
    }

    /// Whether `realm` is under a legal hold.
    pub fn held(&self, realm: Realm) -> bool {
        self.holds.contains(&realm)
    }

    /// Place or lift a legal hold on `realm`: while held, rotation keeps
    /// everything from the realm's oldest retained entry on. The act is
    /// itself recorded, and the answer is its record's sequence number — not
    /// the chain's last, which may be a record of what the sync let go.
    ///
    /// A hold is placed before its record and lifted after it, so a record
    /// that is refused errs toward keeping records: the realm is held still.
    pub fn legal_hold(&mut self, realm: Realm, on: bool, at_ms: u64) -> Result<u64, AuditError> {
        if on {
            self.holds.insert(realm);
        }
        let seq = self.record(at_ms, engram_store_system_realm(), None, None, AuditEvent::LegalHold { realm, on })?;
        if !on {
            self.holds.remove(&realm);
        }
        Ok(seq)
    }

    /// Drop the retained prefix whose every entry is past its class's
    /// retention and in no held realm. Returns the entries dropped.
    ///
    /// The rotation is recorded FIRST, in a record the rotation keeps: a
    /// chain file that starts after genesis must name its start, or the open
    /// refuses it as a dropped prefix — and recorded after, a crash between
    /// the two would leave exactly that. A beacon at the retained head
    /// follows, so the latest beacon attests an entry the chain still holds.
    ///
    /// A loss reported and not yet carried ([`AuditLog::report_dropped`]) is
    /// held over to the record after the rotation's: that record names the
    /// chain's start, and is written in the first record format, which every
    /// build reads. Carried on it, the report made it one a build that cannot
    /// read a report of a loss decodes as nothing, and that build refused the
    /// rotated chain as one whose start no record names.
    pub fn rotate(&mut self, now_ms: u64) -> Result<u64, AuditError> {
        let done = self.rotate_exported(now_ms, &[], 0)?;
        match done.unattested {
            Some(e) => Err(e),
            None => Ok(done.dropped),
        }
    }

    /// [`AuditLog::rotate`] for a trail that is exported (ledger L-2766):
    /// each of `sent` is the first record an export target has yet to be
    /// sent, by the target's place, and a record one of them waits for is
    /// kept past its retention while all that are come to no more than
    /// `max_bytes` of the chain ([`stored_bytes`]). Past that the oldest of
    /// them go, and the chain names them first: one
    /// [`AuditEvent::ExportLost`] for each target that was not sent them.
    ///
    /// A legal hold is not bounded: what it keeps stays, sent or not, and
    /// [`Rotation::unsent_bytes`] says how far past the bound that is.
    /// With no target it is [`AuditLog::rotate`].
    pub fn rotate_exported(&mut self, now_ms: u64, sent: &[u64], max_bytes: u64) -> Result<Rotation, AuditError> {
        let mut done = Rotation::default();
        let mut boundary = self.first_retained();
        for e in self.chain.entries() {
            let class = EventClass::from_kind(e.header.kind).unwrap_or(EventClass::Privileged);
            let expired = e.header.commit_ts.saturating_add(self.retention.of(class)) <= now_ms;
            if !expired || self.holds.contains(&e.header.realm) {
                if self.holds.contains(&e.header.realm) {
                    sometimes!("audit.a legal hold stopped a rotation", true);
                }
                break;
            }
            boundary = e.seq + 1;
        }
        if let Some(&waited_for) = sent.iter().min() {
            let first = self.first_retained();
            let entries = self.chain.entries();
            // Past their retention, whatever a hold keeps of them; and of
            // those, from the first some target waits for.
            let expired = entries
                .iter()
                .take_while(|e| {
                    let class = EventClass::from_kind(e.header.kind).unwrap_or(EventClass::Privileged);
                    e.header.commit_ts.saturating_add(self.retention.of(class)) <= now_ms
                })
                .count();
            let expired = &entries[..expired];
            let unsent = &expired[expired.partition_point(|e| e.seq < waited_for)..];
            // The newest of them that fit, from the end back.
            let (mut keep_from, mut bytes) = (first + expired.len() as u64, 0_u64);
            for e in unsent.iter().rev() {
                bytes = bytes.saturating_add(stored_bytes(e));
                if bytes > max_bytes {
                    break;
                }
                keep_from = e.seq;
            }
            boundary = boundary.min(keep_from);
            done.unsent_bytes = unsent.iter().filter(|e| e.seq >= boundary).map(stored_bytes).sum();
            done.lost = sent
                .iter()
                .enumerate()
                .map(|(target, sent)| (target as u32, (*sent).max(first), boundary))
                .filter(|(_, from, below)| from < below)
                .collect();
        }
        if boundary <= self.first_retained() {
            return Ok(done);
        }
        // Named before they go, and made durable with the rotation's record
        // below, by its sync.
        for &(target, from, below) in &done.lost {
            self.append(
                now_ms,
                engram_store_system_realm(),
                None,
                None,
                AuditEvent::ExportLost { target, from, below },
            )?;
        }
        let pending = self.dropped.take();
        let named = self.record(
            now_ms,
            engram_store_system_realm(),
            None,
            None,
            AuditEvent::Rotated { below: boundary },
        );
        // Nothing reports a loss between the two: the report is the next
        // record's, whether this one was written or not.
        self.dropped = pending;
        named?;
        done.dropped = self
            .chain
            .rotate_sink_below(boundary)
            .map_err(|e| AuditError::Io(e.to_string()))?;
        sometimes!("audit.rotated past retention", true);
        done.unattested = self.beacon().err();
        Ok(done)
    }

    /// An erasure request: the subject's pseudonym becomes unresolvable, and
    /// so do the ones refused logins were recorded as claiming it under
    /// (remediation plan M31) — in `realm`, and in the system realm, which a
    /// login claims under before any realm is known. The records stay,
    /// verifiable and pseudonymous; each erasure is recorded, under the realm
    /// of the pseudonym it unlinked. Returns the subject's own pseudonym, or
    /// a claimed one when it had none of its own.
    ///
    /// As [`AuditLog::erase_subject_everywhere`] does (L-1822), each
    /// pseudonym is unlinked only once its record is appended, so the table
    /// never unlinks one the chain has no record of: an append that fails
    /// leaves the pseudonyms before it unlinked and recorded, and the rest as
    /// they were. The records are made durable together, by one
    /// [`AuditLog::sync`] before this returns; one whose beacon cannot be
    /// published fails the erasure with every record on the disk
    /// ([`AuditLog::durable_len`]). Unlinked first and synced one by one, a
    /// beacon that could not be published after the first record left the
    /// subject's other pseudonyms unlinked with nothing on the record of why.
    /// A realm the table holds no key for names nobody, and none is minted
    /// to look.
    pub fn erase_subject(
        &mut self,
        realm: Realm,
        issuer: &str,
        subject: &str,
        at_ms: u64,
    ) -> Result<Option<Pseudonym>, AuditError> {
        // Looked up, changing nothing: each is unlinked below, once its
        // record is appended.
        let (own, claimed) = self.subjects.own_and_claimed(realm, issuer, subject);
        let system = engram_store_system_realm();
        let before_login = if realm == system {
            None
        } else {
            self.subjects.own_and_claimed(system, issuer, subject).1
        };
        let mut recorded = false;
        for (r, p) in [(realm, own), (realm, claimed), (system, before_login)] {
            if let Some(p) = p {
                self.append(at_ms, r, None, None, AuditEvent::Erased { pseudonym: p })?;
                self.subjects.erase_pseudonym(p);
                sometimes!("audit.a subject was erased", true);
                recorded = true;
            }
        }
        if recorded {
            self.sync()?;
        }
        Ok(own.or(claimed).or(before_login))
    }

    /// An erasure request for a subject wherever the trail holds it
    /// (remediation plan M35): its own pseudonym, and the one refused logins
    /// were recorded as claiming it under, in every realm the subject table
    /// keeps — each realm it acted in, was refused under, was bound a role
    /// in or was claimed in. A statement names a subject and no realm, and a
    /// subject erased from one realm alone would stay linked in the others.
    /// The records stay, verifiable and pseudonymous; each erasure is
    /// recorded, under the realm of the pseudonym it unlinked. Returns each
    /// pseudonym unlinked, with its realm: none when the trail held nothing of
    /// the subject, which is then left as it was, with nothing recorded.
    ///
    /// A source a peer connected from is erased by the name its pseudonym
    /// resolves as: issuer [`SOURCE_ISSUER`], and its address as the subject
    /// (remediation plan M31). Its party is unlinked in every realm too,
    /// wherever a session's opening or a refused login named it.
    ///
    /// Each pseudonym is unlinked only once its record is appended, so the
    /// table never unlinks one the chain has no record of: an append that
    /// fails leaves the pseudonyms before it unlinked and recorded, and the
    /// rest as they were, to be erased again. The records are appended, not
    /// synced: the caller's [`AuditLog::sync`] makes them durable with the
    /// rest of its batch — and one that fails leaves them past
    /// [`AuditLog::durable_len`], so a writer of the subject table can keep
    /// the erasure from it until they are on the disk. Synced one by one, a
    /// beacon that could not be published after the first stopped the rest
    /// from being recorded, with every pseudonym already unlinked.
    ///
    /// [`SOURCE_ISSUER`]: crate::SOURCE_ISSUER
    pub fn erase_subject_everywhere(
        &mut self,
        issuer: &str,
        subject: &str,
        at_ms: u64,
    ) -> Result<Vec<(Realm, Pseudonym)>, AuditError> {
        // Only realms that hold a key already, so no key is minted to look
        // for a subject that was never there; looked up, changing nothing.
        let naming: Vec<(Realm, Pseudonym)> = self
            .subjects
            .realms()
            .into_iter()
            .flat_map(|realm| self.subjects.naming(realm, issuer, subject).into_iter().map(move |p| (realm, p)))
            .collect();
        let mut unlinked = Vec::with_capacity(naming.len());
        for (r, p) in naming {
            self.append(at_ms, r, None, None, AuditEvent::Erased { pseudonym: p })?;
            self.subjects.erase_pseudonym(p);
            sometimes!("audit.a subject was erased", true);
            unlinked.push((r, p));
        }
        Ok(unlinked)
    }

    /// Finish the erasures recorded at or after `from` that the subject
    /// table does not hold — a table restored from disk after a crash
    /// between an erasure's records and the table's write (the owner's
    /// decision of 2026-10-17): the trail said the subject was erased, and
    /// the table still linked it to its records. Each pseudonym an `erased`
    /// record names that still resolves is unlinked, and that is recorded,
    /// under the pseudonym's realm, as a `privileged` record with the `op`
    /// [`ERASURE_FINISHED`] naming it as its target — durable before this
    /// returns, so the caller writes the table only once the trail shows
    /// why. Returns each, with its realm: none when the table holds every
    /// erasure, and then nothing is recorded.
    ///
    /// Only the chain from `from` is read, and of it only the privileged
    /// records are opened: the caller names where the pass that erased
    /// began appending.
    pub fn finish_erasures(&mut self, from: u64, at_ms: u64) -> Result<Vec<(Realm, Pseudonym)>, AuditError> {
        let privileged = EventClass::Privileged.kind();
        let mut left: Vec<(Realm, Pseudonym)> = Vec::new();
        for e in self.chain.tail(from) {
            if e.header.kind != privileged {
                continue;
            }
            let rec = open_entry(self.cipher.as_ref(), e)?;
            if let AuditEvent::Erased { pseudonym } = rec.event {
                if self.subjects.resolve(pseudonym).is_some() && !left.contains(&(rec.realm, pseudonym)) {
                    left.push((rec.realm, pseudonym));
                }
            }
        }
        for (realm, p) in &left {
            self.subjects.erase_pseudonym(*p);
            self.append(at_ms, *realm, None, None, AuditEvent::privileged_on(ERASURE_FINISHED, SchemaName(p.to_hex())))?;
        }
        if !left.is_empty() {
            self.sync()?;
        }
        Ok(left)
    }

    /// Whether the chain holds a `privileged` record filed under the system
    /// realm whose `op` is `op` and whose target is `target`, made at or
    /// after `since_ms`: how a server learns, after a restart, that an
    /// approved erasure was made for its request ([`ERASURE_MADE_FOR`]).
    /// Only those records are opened; the rest are passed over by their
    /// header.
    pub fn privileged_recorded(&self, op: &str, target: &str, since_ms: u64) -> Result<bool, AuditError> {
        let privileged = EventClass::Privileged.kind();
        let system = engram_store_system_realm();
        for e in self.chain.entries() {
            if e.header.kind != privileged || e.header.realm != system || e.header.commit_ts < since_ms {
                continue;
            }
            let rec = open_entry(self.cipher.as_ref(), e)?;
            if matches!(&rec.event, AuditEvent::Privileged { op: o, target: Some(t) } if o == op && t.0 == target) {
                return Ok(true);
            }
        }
        Ok(false)
    }

    /// The realms under a legal hold — the trail's own, and `also`, ones its
    /// caller keeps — whose records may name `subject` of `issuer`, by what
    /// the subject table holds of it. An erasure waits while any does (the
    /// owner's decision of 2026-10-17): a hold keeps records for a legal
    /// claim, and an erasure would take from them whom they are about. Asked
    /// of the table as it stands, minting nothing.
    ///
    /// A record names the parties it carries — a claim made in the
    /// subject's name, an address — under its own realm, and its actor
    /// under its realm when the actor belongs to it and under the system
    /// realm when it does not. So a held realm's records name the subject
    /// when the table links it to a pseudonym in that realm — its own, a
    /// claim, or for issuer [`SOURCE_ISSUER`] the address's — and, whatever
    /// realm is held, when the subject acts under a pseudonym of the system
    /// realm's: an administrator of the server, or an identity that acted in
    /// a realm it does not belong to, may be the actor of any realm's
    /// records under it, and which ones only the sealed records say.
    ///
    /// [`SOURCE_ISSUER`]: crate::SOURCE_ISSUER
    pub fn held_naming(&self, issuer: &str, subject: &str, also: &BTreeSet<Realm>) -> Vec<Realm> {
        let anywhere = self.subjects.acts_under(engram_store_system_realm(), issuer, subject);
        self.holds
            .union(also)
            .copied()
            .filter(|r| anywhere || self.subjects.names(*r, issuer, subject))
            .collect()
    }

    /// Who a pseudonym is, while it resolves.
    pub fn resolve(&self, p: Pseudonym) -> Option<(&str, &str)> {
        self.subjects.resolve(p)
    }

    /// The subject table's keys and subjects as bytes, whole
    /// ([`Subjects::encode`]): what a table written before L-1614 holds. Its
    /// parties are written apart ([`AuditLog::parties_bytes`]).
    pub fn subjects_bytes(&self) -> Vec<u8> {
        self.subjects.encode()
    }

    /// The subject table, for its owner to write what has changed of it to
    /// its segments on disk ([`Subjects::unwritten_frame`],
    /// [`Subjects::merged_frame`]) and its parties' files
    /// ([`Subjects::encode_party_file`]), and say where it went: the trail's
    /// own thread, which is all that pseudonymises.
    pub fn subjects_mut(&mut self) -> &mut Subjects {
        &mut self.subjects
    }

    /// A number that moves whenever [`AuditLog::subjects_bytes`] may have
    /// ([`Subjects::changes`]): whether there is anything to persist, known
    /// without encoding the table.
    pub fn subjects_changes(&self) -> u64 {
        self.subjects.changes()
    }

    /// The subject table's parties as bytes, for sealed persistence apart
    /// from its subjects ([`Subjects::encode_parties`]).
    pub fn parties_bytes(&self) -> Vec<u8> {
        self.subjects.encode_parties()
    }

    /// A number that moves whenever [`AuditLog::parties_bytes`] may have
    /// ([`Subjects::party_changes`]).
    pub fn party_changes(&self) -> u64 {
        self.subjects.party_changes()
    }

    /// A number that moves whenever a party is erased
    /// ([`Subjects::party_erasures`]): a change to the parties that is owed,
    /// and not to be put off.
    pub fn party_erasures(&self) -> u64 {
        self.subjects.party_erasures()
    }
}

/// What [`AuditLog::quarantine`] did.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Quarantine {
    /// Where the refused chain went, every byte of it — `None` when it was
    /// missing, with nothing to move.
    pub moved_to: Option<PathBuf>,
    /// Where it broke — the first record that failed and its byte offset —
    /// or `None` when it was refused for its beacon or its start.
    pub broken: Option<(u64, u64)>,
    /// The hash the new chain continues from.
    pub last_good_hash: [u8; 32],
    /// The sequence the new chain resumes at.
    pub resumes_at: u64,
    /// The first number the old chain did not hold, where the new one resumes
    /// past it: those between are not used, and the chain says so.
    pub skipped_from: Option<u64>,
    /// Where beacons that did not authenticate were moved, if they were.
    pub beacons_set_aside: Option<String>,
}

/// The system realm — named here rather than imported, so this crate needs
/// nothing from the store.
fn engram_store_system_realm() -> Realm {
    Realm(0)
}

fn wal_error(e: WalError) -> AuditError {
    match e {
        WalError::Broken { seq, offset } => AuditError::Broken { seq, offset },
        e => AuditError::Io(e.to_string()),
    }
}

/// The chain file at `wal`, read without opening it for writing — `None`
/// when its directory is there and the file is not. A directory that is not
/// there is refused by name: that is a path that names no trail, not a chain
/// deleted from one, and its beacons would judge it cut to nothing.
fn scan_if_there(wal: &Path) -> Result<Option<WalScan>, AuditError> {
    match Wal::scan_file(wal) {
        Ok(scan) => Ok(Some(scan)),
        Err(WalError::Io(e)) if e.kind() == std::io::ErrorKind::NotFound => {
            let dir = wal.parent().filter(|d| !d.as_os_str().is_empty()).unwrap_or(Path::new("."));
            if dir.is_dir() {
                Ok(None)
            } else {
                Err(AuditError::Io(format!(
                    "{} is not a directory: no audit trail is there",
                    dir.display()
                )))
            }
        }
        Err(e) => Err(wal_error(e)),
    }
}

/// What a missing chain is read as: no records, from genesis — which its
/// beacons then judge, so one they attest was cut to nothing.
fn empty_scan() -> WalScan {
    WalScan {
        anchor: WalAnchor::genesis(),
        entries: Vec::new(),
        end: 0,
        tail: WalTail::Clean,
    }
}

/// `chain` against `latest`, the latest beacon in `store`: authenticated
/// first when the audit key is at hand; then checked against every beacon
/// before it, since a rollback puts back a beacon that authenticates; then
/// compared. The rollback check needs no key — it compares lengths — so a
/// keyless verifier makes it too.
fn judge(
    chain: &CommitLog,
    cipher: Option<&dyn AuditCipher>,
    store: &dyn BeaconStore,
    latest: Option<Beacon>,
) -> Result<BeaconCheck, AuditError> {
    let Some(b) = latest else {
        return Ok(BeaconCheck::NoBeacon);
    };
    if let Some(c) = cipher {
        if !authentic(c, &b)? {
            counted!("audit.beacons refused as forged");
            return Ok(BeaconCheck::Forged { len: b.len });
        }
    }
    let mut highest = 0u64;
    store.each(&mut |x| highest = highest.max(x.len))?;
    if highest > b.len {
        counted!("audit.rolled-back beacons refused");
        return Ok(BeaconCheck::Rewound {
            highest,
            latest: b.len,
        });
    }
    Ok(check_against(chain, b))
}

/// Whether some record in `chain` names `anchor` as where the chain's file
/// starts: a rotation to it, or a quarantine that resumed there from its
/// hash. Genesis needs no record.
///
/// Opened with the audit key, so a writer without it cannot supply one — and
/// searched from the newest record back, because the record naming a file's
/// start is written just before the rotation that set it, with only what came
/// since after it.
fn anchor_named(
    chain: &CommitLog,
    cipher: &dyn AuditCipher,
    anchor: WalAnchor,
) -> Result<bool, AuditError> {
    if anchor == WalAnchor::genesis() {
        return Ok(true);
    }
    let privileged = EventClass::Privileged.kind();
    for e in chain.entries().iter().rev() {
        if e.header.kind != privileged || e.header.realm != engram_store_system_realm() {
            continue;
        }
        let event = match open_entry(cipher, e) {
            Ok(r) => r.event,
            // Without the key nothing can be said; a record that does not
            // open under it names nothing.
            Err(AuditError::Key(k)) => return Err(AuditError::Key(k)),
            Err(_) => continue,
        };
        match event {
            AuditEvent::Rotated { below } if below == anchor.first_seq => return Ok(true),
            AuditEvent::Quarantined {
                resumes_at,
                last_good_hash,
                ..
            } if resumes_at == anchor.first_seq && last_good_hash == anchor.prev_hash => {
                return Ok(true);
            }
            _ => {}
        }
    }
    counted!("audit.unnamed starts refused");
    Ok(false)
}

/// Open one chain entry's payload.
pub fn open_entry(cipher: &dyn AuditCipher, e: &Entry) -> Result<AuditRecord, AuditError> {
    let plain = cipher.open(&e.payload, &binding(e.seq, &e.header))?;
    AuditRecord::decode(&plain).ok_or(AuditError::Malformed)
}

/// Check `chain` against beacon `b`.
pub fn check_against(chain: &CommitLog, b: Beacon) -> BeaconCheck {
    if chain.len() < b.len {
        sometimes!("audit.a truncated chain was detected by its beacon", true);
        return BeaconCheck::Truncated {
            attested: b.len,
            found: chain.len(),
        };
    }
    if b.len == 0 {
        return BeaconCheck::Consistent;
    }
    match chain.tail(b.len - 1).first() {
        Some(e) if e.seq == b.len - 1 => {
            if e.hash == b.head {
                BeaconCheck::Consistent
            } else {
                BeaconCheck::Diverged { seq: e.seq }
            }
        }
        // The attested entry was rotated away. If nothing was appended since,
        // the chain's retained head IS that entry's hash; otherwise the
        // rotation's own beacon (published after it, at the retained head,
        // so never older than this one) is the one that can be checked.
        _ if chain.len() == b.len && chain.head() != b.head => {
            BeaconCheck::Diverged { seq: b.len - 1 }
        }
        _ => BeaconCheck::Consistent,
    }
}

/// Verify a chain FILE with no key and no server: read it — never opening it
/// for writing, so it changes no byte — check every hash, and compare the
/// chain against the latest beacon, and that beacon against every one before
/// it for a rollback. `Broken` names the first record that fails; the beacon
/// is compared with what verified before it. A file that is not there is an
/// empty chain, which a beacon attesting records finds cut short.
///
/// Without the key a beacon is COMPARED, not authenticated: a forger's beacon
/// for a cut chain would compare as consistent. [`verify_chain`] with the
/// audit key authenticates it.
pub fn verify_file(wal: &Path, beacons: &dyn BeaconStore) -> Result<(ChainVerify, BeaconCheck), AuditError> {
    let r = verify_chain(wal, Some(beacons), None)?;
    Ok((r.chain, r.beacon.unwrap_or(BeaconCheck::NoBeacon)))
}

/// What a read-only verification of a chain file found.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChainReport {
    /// Where the file's chain starts.
    pub anchor: WalAnchor,
    /// `Intact` over every record, or `Broken` at the first that fails.
    pub chain: ChainVerify,
    /// What follows the records that verified.
    pub tail: WalTail,
    /// The records that verified, and the head they reach.
    pub verified: (u64, [u8; 32]),
    /// Against the latest beacon, when beacons were given — authenticated
    /// when the audit key was. A store whose latest line is not a beacon is
    /// [`BeaconCheck::Unreadable`] here, a finding like any other, so the
    /// report is made and a quarantine can set those beacons aside.
    pub beacon: Option<BeaconCheck>,
    /// Whether a record names the file's start — known only with the audit
    /// key, which the record is sealed under.
    pub anchor_named: Option<bool>,
    /// Whether there was no chain file at all. It is then read as an empty
    /// chain from genesis, which its beacons judge: one they attest records
    /// of was cut to nothing.
    pub missing: bool,
}

impl ChainReport {
    /// Whether the chain stands: it is there, every record verifies, the
    /// beacon (if checked) stands, and the start (if checked) is named. A
    /// torn final record does not fail it; the open discards one.
    pub fn stands(&self) -> bool {
        !self.missing && self.holds()
    }

    /// Whether the chain would stand but for being missing: what a server
    /// opening it would accept. A missing chain that holds is one nothing
    /// attests, over which a server starts a new chain, so there is nothing
    /// to quarantine; one that does not was deleted from under its beacons.
    pub fn holds(&self) -> bool {
        let empty = self.verified.0 == 0;
        matches!(self.chain, ChainVerify::Intact { .. })
            && match self.beacon {
                None | Some(BeaconCheck::Consistent) => true,
                Some(BeaconCheck::NoBeacon) => empty,
                Some(_) => false,
            }
            && self.anchor_named != Some(false)
    }

    /// Whether the audit key was at hand: the latest beacon, when beacons
    /// were checked, was authenticated under it, not merely compared — a
    /// forger's beacon for a cut chain compares as consistent — and where the
    /// chain starts was checked.
    pub fn authenticated(&self) -> bool {
        self.anchor_named.is_some()
    }
}

/// Verify the chain file at `wal` read-only — it is never opened for writing
/// — against `beacons` if given, and, with the audit key, authenticate the
/// latest beacon and check that the file's start is named. A chain file that
/// is not there is reported [`ChainReport::missing`], judged by its beacons
/// as an empty chain, rather than refused as a file that could not be read.
pub fn verify_chain(
    wal: &Path,
    beacons: Option<&dyn BeaconStore>,
    cipher: Option<&dyn AuditCipher>,
) -> Result<ChainReport, AuditError> {
    let found = scan_if_there(wal)?;
    let missing = found.is_none();
    let scan = found.unwrap_or_else(empty_scan);
    let mut chain = CommitLog::new();
    chain.seed_anchor(scan.anchor);
    for e in scan.entries {
        chain.append(e.header, e.payload);
    }
    let verified = (chain.len(), chain.head());
    let v = match scan.tail {
        WalTail::Broken { seq, .. } => ChainVerify::Broken { seq },
        WalTail::Clean | WalTail::Torn { .. } => ChainVerify::Intact {
            len: verified.0,
            head: verified.1,
        },
    };
    let beacon = match beacons {
        Some(b) => Some(match b.latest() {
            Ok(latest) => judge(&chain, cipher, b, latest)?,
            Err(AuditError::BeaconUnreadable(_)) => BeaconCheck::Unreadable,
            Err(e) => return Err(e),
        }),
        None => None,
    };
    let anchor_named = match cipher {
        Some(c) => Some(anchor_named(&chain, c, scan.anchor)?),
        None => None,
    };
    Ok(ChainReport {
        anchor: scan.anchor,
        chain: v,
        tail: scan.tail,
        verified,
        beacon,
        anchor_named,
        missing,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::subjects::GROUP_SESSION_SOURCES;
    use engram_crypto::{KeyRingConfig, KeyTable, LocalCustodian, MemoryKeyTable, SystemKeyRng};

    /// A party the subject table let go for room is taken for recorded only
    /// once the chain's fsync has reached the record of it (L-1820;
    /// remediation plan M31), not as soon as that record is appended. A disk
    /// that takes the record's write and then refuses the fsync — EIO, the
    /// file latched — leaves no count waiting for its record, and the record
    /// past [`AuditLog::durable_len`]: only the fsync's half of
    /// [`AuditLog::let_go_durable`] tells it, and without it the server's
    /// writer of the subject table would take the party out of its realm's
    /// parties on disk while a crash could still lose the record that
    /// explains it. A failure the server's tests inject stops the sync
    /// before the record is appended: one cut short leaves the count waiting,
    /// and a latched file refuses the record's append and hands the count
    /// back. Either way the other half tells. Realm 7's sources that only
    /// sessions' openings named, one past their bound, then one more.
    #[test]
    fn a_party_let_go_whose_record_was_appended_and_whose_fsync_failed_is_not_taken_for_recorded() {
        let dir = std::env::temp_dir().join(format!("engram-audit-let-go-fsync-{}", std::process::id()));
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
        let mut log = AuditLog::open(
            &dir.join("audit.wal"),
            Arc::clone(&cipher),
            Arc::clone(&rng),
            Retention::default(),
            Box::new(MemoryBeacons::default()),
            100,
        )
        .expect("a new chain");
        let source = |i: usize| format!("198.51.100.{i}");
        // Whether the newest record is one that realm 7 let one source go.
        let newest_lets_one_go = |log: &AuditLog| {
            log.entries_from(0).last().is_some_and(|e| {
                open_entry(cipher.as_ref(), e)
                    .is_ok_and(|r| r.realm == Realm(7) && matches!(r.event, AuditEvent::PartiesLetGo { sessions: 1, .. }))
            })
        };
        for i in 0..=GROUP_SESSION_SOURCES {
            log.subjects_mut().source_pseudonym(Realm(7), &source(i), Held::BySession, rng.as_ref()).expect("a source");
        }
        let waiting = log.let_go_durable();
        log.make_durable().expect("the first source's letting go is made durable");
        let synced = (newest_lets_one_go(&log), log.let_go_durable());
        // One more lets the second go. Its record is appended, and the disk
        // then refuses the fsync, as one that returns EIO for it does.
        log.subjects_mut()
            .source_pseudonym(Realm(7), &source(GROUP_SESSION_SOURCES + 1), Held::BySession, rng.as_ref())
            .expect("one more source");
        log.record_let_go().expect("the record of the second source's letting go is appended");
        let appended = (newest_lets_one_go(&log), log.subjects.let_go_pending(), log.durable_len() < log.len());
        let failed = log.fail_sink("injected: the disk refused the chain's fsync");
        let refused = log.make_durable().is_err();
        let after = log.let_go_durable();
        drop(log);
        let _ = std::fs::remove_dir_all(&dir);
        assert!(!waiting, "a party let go with no record of it appended was taken for recorded");
        assert_eq!(
            synced,
            (true, true),
            "the fixture: the first source's letting go was not made durable: (the newest record says so, taken for \
             recorded)"
        );
        assert_eq!(
            appended,
            (true, false, true),
            "the fixture: the second source's letting go was not appended past the chain's durable length: (the \
             newest record says so, a count waits, past the durable length)"
        );
        assert!(failed && refused, "the fixture: the chain's fsync was not refused");
        assert!(
            !after,
            "a party let go whose record was appended and whose fsync the disk refused was taken for recorded, so the \
             parties on disk could take it out with nothing on the disk to say why"
        );
    }
}
