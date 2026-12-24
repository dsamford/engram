//! The point in the log a paged store's segments stand on (ledger L-2188).
//!
//! A paged store keeps its history in segment files and, from the last
//! checkpoint on, in its log. The log may live in a directory of its own
//! (`--wal-dir`), on another device. An open used to verify the log's chain
//! only from the log's own anchor, so it replayed whatever log it found:
//! another store's, a copy from before or after the one the segments were
//! checkpointed against, or a new empty one where the log was lost. Each
//! opened; each answered with rows the store never held, or without
//! acknowledged writes, and said nothing.
//!
//! So each checkpoint records, beside the segments and before it rotates the
//! log, the anchor it rotates the log to ([`LogPoint`]): the first sequence
//! the log must hold and the chain hash before it, and the newest commit the
//! segments held on disk then. An open takes a log that stands on the point
//! ([`LogPoint::stands_on`]): one anchored at it, or anchored below it whose
//! chain runs through it. A crash between the point's write and the log's
//! rotation leaves the old log, whose chain runs through the new point.
//!
//! The point is MACed under the log's beacon key in a store that seals at
//! rest, hashed in one that does not, as the release stamps are
//! ([`crate::ReleaseStamps`]).

use std::io::Write;
use std::path::{Path, PathBuf};

use engram_observe::counted;

use crate::{BeaconMac, ChainVerify, CommitLog, Entry, WalAnchor};

/// The point's file, in a paged store's directory.
pub const LOG_POINT_FILE: &str = "engram.log-point";

/// The first bytes of a point file.
const MAGIC: [u8; 8] = *b"ENGRLPT1";
/// The format a point file is written in.
const VERSION: u32 = 1;
/// The domain a point file's tag is computed under.
const DOMAIN: &[u8] = b"engram-log-point-v1";

/// Where `dir`'s point file is.
#[must_use]
pub fn log_point_path(dir: &Path) -> PathBuf {
    dir.join(LOG_POINT_FILE)
}

/// The point in the log a paged store's segments stand on.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LogPoint {
    /// The anchor the log was rotated to: every record below
    /// `anchor.first_seq` is in a segment, and the log holds every record
    /// from it on.
    pub anchor: WalAnchor,
    /// The newest commit timestamp the store's segments on disk held when
    /// the point was recorded.
    pub segments_upto: u64,
}

/// A point file that is there but cannot be taken: torn, altered, or tagged
/// otherwise than the store requires.
#[derive(Debug)]
pub struct PointNotWhole(pub PathBuf);

impl std::fmt::Display for PointNotWhole {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "{} is not whole, or not tagged under this store's keys: the log the segments stand on cannot be told",
            self.0.display()
        )
    }
}

impl std::error::Error for PointNotWhole {}

impl LogPoint {
    /// The file's bytes, tagged: under `mac` when the log writes beacons,
    /// else hashed.
    fn encode(&self, mac: Option<&BeaconMac>) -> Vec<u8> {
        let mut b = Vec::with_capacity(8 + 4 + 8 + 32 + 8 + 1 + 32);
        b.extend_from_slice(&MAGIC);
        b.extend_from_slice(&VERSION.to_be_bytes());
        b.extend_from_slice(&self.anchor.first_seq.to_be_bytes());
        b.extend_from_slice(&self.anchor.prev_hash);
        b.extend_from_slice(&self.segments_upto.to_be_bytes());
        b.push(u8::from(mac.is_some()));
        let tag = tag(&b, mac);
        b.extend_from_slice(&tag);
        b
    }

    /// The point `bytes` hold, when they are whole and tagged as `mac`
    /// requires: under it, or hashed with none.
    fn decode(bytes: &[u8], mac: Option<&BeaconMac>) -> Option<LogPoint> {
        if bytes.len() != 8 + 4 + 8 + 32 + 8 + 1 + 32 {
            return None;
        }
        let (body, tagged) = bytes.split_at(bytes.len() - 32);
        let differs = tag(body, mac).iter().zip(tagged).fold(0u8, |d, (a, b)| d | (a ^ b));
        if differs != 0 || body.last() != Some(&u8::from(mac.is_some())) {
            return None;
        }
        if body[..8] != MAGIC || body[8..12] != VERSION.to_be_bytes() {
            return None;
        }
        let first_seq = u64::from_be_bytes(body[12..20].try_into().ok()?);
        let prev_hash: [u8; 32] = body[20..52].try_into().ok()?;
        let segments_upto = u64::from_be_bytes(body[52..60].try_into().ok()?);
        Some(LogPoint {
            anchor: WalAnchor { first_seq, prev_hash },
            segments_upto,
        })
    }

    /// Write the point into the paged directory `dir`, durably — to a
    /// sibling, synced, renamed over the point file and the directory synced
    /// — under `mac` when the log writes beacons, else hashed.
    ///
    /// # Errors
    /// Any error writing, syncing or renaming the file.
    pub fn write(&self, dir: &Path, mac: Option<&BeaconMac>) -> std::io::Result<()> {
        let path = log_point_path(dir);
        let tmp = path.with_extension("log-point.tmp");
        {
            let mut f = std::fs::File::create(&tmp)?;
            f.write_all(&self.encode(mac))?;
            f.sync_all()?;
        }
        std::fs::rename(&tmp, &path)?;
        counted!("wal.log point recorded");
        crate::sync_parent_dir(&path)
    }

    /// The point recorded in the paged directory `dir`, tagged as `mac`
    /// requires. `Ok(None)` when there is none: a store from before points
    /// were recorded.
    ///
    /// # Errors
    /// A point file that is there and cannot be read, or is not whole.
    pub fn read(dir: &Path, mac: Option<&BeaconMac>) -> Result<Option<LogPoint>, Box<dyn std::error::Error + Send + Sync>> {
        let path = log_point_path(dir);
        match std::fs::read(&path) {
            Ok(bytes) => match Self::decode(&bytes, mac) {
                Some(p) => Ok(Some(p)),
                None => Err(Box::new(PointNotWhole(path))),
            },
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(Box::new(e)),
        }
    }

    /// Whether a log anchored at `anchor` and holding `entries` — whose chain
    /// from `anchor` is verified — stands on this point: anchored at it, or
    /// anchored below it with records through `anchor.first_seq - 1` whose
    /// chain hash there is the point's.
    #[must_use]
    pub fn stands_on(&self, anchor: WalAnchor, entries: &[Entry]) -> bool {
        if anchor.first_seq == self.anchor.first_seq {
            return anchor.prev_hash == self.anchor.prev_hash;
        }
        if anchor.first_seq > self.anchor.first_seq {
            return false;
        }
        let Ok(below) = usize::try_from(self.anchor.first_seq - anchor.first_seq) else {
            return false;
        };
        if below > entries.len() {
            return false;
        }
        matches!(
            CommitLog::verify_entries_from(anchor, &entries[..below]),
            ChainVerify::Intact { head, .. } if head == self.anchor.prev_hash
        )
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

#[cfg(test)]
mod tests {
    use super::*;

    fn dir(tag: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("engram_log_point_{}_{tag}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).expect("mkdir");
        d
    }

    fn point() -> LogPoint {
        LogPoint {
            anchor: WalAnchor {
                first_seq: 42,
                prev_hash: [7; 32],
            },
            segments_upto: 1_000,
        }
    }

    #[test]
    fn a_point_reads_back_as_written_hashed_or_under_a_mac() {
        let d = dir("roundtrip");
        assert!(LogPoint::read(&d, None).expect("none").is_none(), "no file, no point");
        point().write(&d, None).expect("write");
        assert_eq!(LogPoint::read(&d, None).expect("read"), Some(point()));
        let mac: BeaconMac = std::sync::Arc::new(|m: &[u8]| *blake3::keyed_hash(&[9; 32], m).as_bytes());
        assert!(LogPoint::read(&d, Some(&mac)).is_err(), "a hashed point is not taken where a MAC is required");
        point().write(&d, Some(&mac)).expect("write");
        assert_eq!(LogPoint::read(&d, Some(&mac)).expect("read"), Some(point()));
        assert!(LogPoint::read(&d, None).is_err(), "nor a MACed one as hashed");
        let other: BeaconMac = std::sync::Arc::new(|m: &[u8]| *blake3::keyed_hash(&[8; 32], m).as_bytes());
        assert!(LogPoint::read(&d, Some(&other)).is_err(), "nor one under another key");
        let mut bytes = std::fs::read(log_point_path(&d)).expect("read");
        bytes[14] ^= 1;
        std::fs::write(log_point_path(&d), &bytes).expect("write");
        assert!(LogPoint::read(&d, Some(&mac)).is_err(), "nor an altered one");
        std::fs::write(log_point_path(&d), &bytes[..20]).expect("write");
        assert!(LogPoint::read(&d, Some(&mac)).is_err(), "nor a torn one");
        let _ = std::fs::remove_dir_all(&d);
    }
}
