//! What a log released below its file's first record, by tenant, kept beside
//! the file across a restart (ledger L-1713).
//!
//! A log tells a change feed whose records it released from memory
//! ([`crate::CommitLog::released_after`], ledger L-1575), so a release that
//! took only other tenants' records refuses no position of this tenant's. A
//! log reopened from a checkpointed file could not say whose records lay
//! below the file's anchor: it counted them every tenant's, and after a
//! restart every tenant's position from before the file's first record was
//! refused once its graph committed, a tenant that lost nothing included.
//!
//! So a checkpoint writes, beside the file it rotated, each tenant's newest
//! commit timestamp below the file's first record ([`ReleaseStamps`]), and an
//! open that finds the stamps of the very file it opens seeds its log with
//! them ([`crate::CommitLog::seed_anchor_released`]). What the stamps say is
//! what the log's routing headers say in the clear: a tenant's realm and
//! namespace and a commit timestamp, nothing a tenant wrote.
//!
//! The stamps are bound to the file's anchor — its first sequence and the
//! chain hash before it — and are MACed with the log's beacon key in a store
//! that seals at rest, hashed in one that does not. Stamps of another file,
//! a copy torn or altered, or hashed where a MAC is required are never read:
//! the log counts what lies below its anchor every tenant's, as it did
//! before. A tenant missing from stamps that are read would have its
//! positions answered short, so stamps are only ever trusted whole.

use std::collections::BTreeMap;
use std::io::Write;
use std::path::{Path, PathBuf};

use engram_observe::counted;

use crate::{BeaconMac, Namespace, Realm, WalAnchor};

/// The first bytes of a stamps file.
const MAGIC: [u8; 8] = *b"ENGRRLS1";

/// The format a stamps file is written in.
const VERSION: u32 = 1;

/// The domain a stamps file's tag is computed under.
const DOMAIN: &[u8] = b"engram-wal-release-stamps-v1";

/// What a log can say of records below its anchor whose tenants it never
/// knew: those below the anchor of a file it was opened from with no stamps.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Unattributed {
    /// None: every record released below the anchor is attributed.
    None,
    /// Some, every one of them committed before this timestamp: a position
    /// before it is one they may have been after, for any tenant.
    Before(u64),
    /// Some, and the log had held no record past them to date them by: every
    /// position is before them, until a record is appended.
    Unknown,
}

/// What a log released from memory of one tenant's records, read once
/// ([`crate::CommitLog::released_for`]) and asked of as many positions as a
/// reader likes: a change feed looking for the first position it answers
/// reads it once for a run of entries, rather than taking the log's lock,
/// which every commit takes, once for each.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Released {
    /// The commit timestamp of the newest of the tenant's records released;
    /// `None` for none.
    pub newest: Option<u64>,
    /// The point a history purge of the log's window noted for the tenant
    /// ([`crate::CommitLog::purged_after`]); `None` for none.
    pub purged: Option<u64>,
    /// Records released before the log could say whose they were.
    pub unattributed: Unattributed,
}

/// Whether `noted`, a commit timestamp a tenant's records were released or
/// purged to, is after the position `(ts, seen)`.
fn past(noted: Option<u64>, ts: u64, seen: u64) -> bool {
    noted.is_some_and(|noted| noted > ts || (noted == ts && seen != u64::MAX))
}

impl Released {
    /// Whether a record released or purged was committed after the position
    /// `(ts, seen)` — past `seen` of the node and relationship records
    /// committed at `ts`, `u64::MAX` for all of them:
    /// [`crate::CommitLog::released_after`]'s answer. Monotone in the
    /// position: refused at one, refused at every one before it.
    #[must_use]
    pub fn after(&self, ts: u64, seen: u64) -> bool {
        let unattributed = match self.unattributed {
            Unattributed::None => false,
            Unattributed::Before(first) => ts < first,
            Unattributed::Unknown => true,
        };
        past(self.newest, ts, seen) || past(self.purged, ts, seen) || unattributed
    }

    /// [`Released::after`] for a history purge's notes alone
    /// ([`crate::CommitLog::purged_after`]).
    #[must_use]
    pub fn purged_after(&self, ts: u64, seen: u64) -> bool {
        past(self.purged, ts, seen)
    }
}

/// Each tenant's newest commit timestamp among the records below a log
/// file's first record, bound to that file's anchor: see the module.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReleaseStamps {
    /// The anchor of the file the stamps describe.
    pub anchor: WalAnchor,
    /// Each tenant that had a record below the anchor, and the newest commit
    /// timestamp of those records.
    pub by_tenant: BTreeMap<(Realm, Namespace), u64>,
    /// Records below the anchor whose tenants are not known.
    pub unattributed: Unattributed,
}

/// The stamps file beside the write-ahead log at `wal`.
#[must_use]
pub fn release_stamps_path(wal: &Path) -> PathBuf {
    wal.with_extension("wal.released")
}

impl ReleaseStamps {
    /// The file's bytes, tagged: under `mac` when the log writes beacons,
    /// else hashed.
    fn encode(&self, mac: Option<&BeaconMac>) -> Vec<u8> {
        let mut b = Vec::with_capacity(8 + 4 + 8 + 32 + 9 + 4 + self.by_tenant.len() * 16 + 1 + 32);
        b.extend_from_slice(&MAGIC);
        b.extend_from_slice(&VERSION.to_be_bytes());
        b.extend_from_slice(&self.anchor.first_seq.to_be_bytes());
        b.extend_from_slice(&self.anchor.prev_hash);
        let (kind, ts) = match self.unattributed {
            Unattributed::None => (0u8, 0u64),
            Unattributed::Before(ts) => (1, ts),
            Unattributed::Unknown => (2, 0),
        };
        b.push(kind);
        b.extend_from_slice(&ts.to_be_bytes());
        b.extend_from_slice(&(self.by_tenant.len() as u32).to_be_bytes());
        for ((realm, ns), ts) in &self.by_tenant {
            b.extend_from_slice(&realm.0.to_be_bytes());
            b.extend_from_slice(&ns.0.to_be_bytes());
            b.extend_from_slice(&ts.to_be_bytes());
        }
        b.push(u8::from(mac.is_some()));
        let tag = tag(&b, mac);
        b.extend_from_slice(&tag);
        b
    }

    /// The stamps `bytes` hold, when they are whole, tagged as `mac` requires
    /// — under it, or hashed with none — and of `anchor`'s file.
    fn decode(bytes: &[u8], anchor: WalAnchor, mac: Option<&BeaconMac>) -> Option<ReleaseStamps> {
        let (body, tagged) = bytes.split_at_checked(bytes.len().checked_sub(32)?)?;
        // Compared without stopping at the first difference, as a beacon's is.
        let differs = tag(body, mac).iter().zip(tagged).fold(0u8, |d, (a, b)| d | (a ^ b));
        if differs != 0 || body.last() != Some(&u8::from(mac.is_some())) {
            return None;
        }
        let mut r = Reader(&body[..body.len() - 1]);
        if r.take(8)? != MAGIC || r.u32()? != VERSION {
            return None;
        }
        let first_seq = r.u64()?;
        let prev_hash: [u8; 32] = r.take(32)?.try_into().ok()?;
        if first_seq != anchor.first_seq || prev_hash != anchor.prev_hash {
            return None;
        }
        let unattributed = match (r.take(1)?[0], r.u64()?) {
            (0, _) => Unattributed::None,
            (1, ts) => Unattributed::Before(ts),
            (2, _) => Unattributed::Unknown,
            _ => return None,
        };
        let n = r.u32()? as usize;
        let mut by_tenant = BTreeMap::new();
        for _ in 0..n {
            let tenant = (Realm(r.u32()?), Namespace(r.u32()?));
            by_tenant.insert(tenant, r.u64()?);
        }
        r.0.is_empty().then_some(ReleaseStamps {
            anchor,
            by_tenant,
            unattributed,
        })
    }

    /// Write the stamps beside the log at `wal`, durably — to a sibling,
    /// synced, renamed over the stamps file and its directory synced — under
    /// `mac` when the log writes beacons, else hashed.
    pub fn write(&self, wal: &Path, mac: Option<&BeaconMac>) -> std::io::Result<()> {
        let path = release_stamps_path(wal);
        let tmp = path.with_extension("released.tmp");
        {
            let mut f = std::fs::File::create(&tmp)?;
            f.write_all(&self.encode(mac))?;
            f.sync_all()?;
        }
        std::fs::rename(&tmp, &path)?;
        counted!("wal.release stamps written");
        crate::sync_parent_dir(&path)
    }

    /// The stamps beside the log at `wal` that describe the file anchored at
    /// `anchor`, tagged as `mac` requires; `None` for none, another file's,
    /// or any that are not whole — which the log then counts every tenant's.
    #[must_use]
    pub fn read(wal: &Path, anchor: WalAnchor, mac: Option<&BeaconMac>) -> Option<ReleaseStamps> {
        let bytes = std::fs::read(release_stamps_path(wal)).ok()?;
        let stamps = Self::decode(&bytes, anchor, mac);
        if stamps.is_none() {
            counted!("wal.release stamps not of the file, or not whole, passed over");
        }
        stamps
    }
}

/// The tag over `body`: its MAC under the log's beacon key, or its hash.
fn tag(body: &[u8], mac: Option<&BeaconMac>) -> [u8; 32] {
    let mut m = Vec::with_capacity(DOMAIN.len() + body.len());
    m.extend_from_slice(DOMAIN);
    m.extend_from_slice(body);
    match mac {
        Some(mac) => mac(&m),
        None => *blake3::hash(&m).as_bytes(),
    }
}

/// A cursor over a stamps file's bytes.
struct Reader<'a>(&'a [u8]);

impl<'a> Reader<'a> {
    fn take(&mut self, n: usize) -> Option<&'a [u8]> {
        let (head, rest) = self.0.split_at_checked(n)?;
        self.0 = rest;
        Some(head)
    }

    fn u32(&mut self) -> Option<u32> {
        self.take(4)?.try_into().ok().map(u32::from_be_bytes)
    }

    fn u64(&mut self) -> Option<u64> {
        self.take(8)?.try_into().ok().map(u64::from_be_bytes)
    }
}
