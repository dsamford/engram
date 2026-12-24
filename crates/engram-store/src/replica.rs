//! M8 — the replica, backup/restore verification, and PITR.
//!
//! # The replica verifies AS IT CONSUMES
//!
//! A follower that trusts its feed is a copy of whatever the feed became.
//! [`Replica::apply`] recomputes the hash chain entry by entry against its
//! OWN head — a tampered entry, a fork, or a gap refuses at the entry that
//! broke, with its sequence named. Retransmitted already-applied entries are
//! skipped idempotently (catch-up overlaps are normal); a FUTURE sequence is
//! a gap and never skipped over, because "skip the hole and keep going" is
//! how a replica silently diverges while reporting healthy.
//!
//! # A replica holding the keys applies only what a beacon covers
//!
//! The hash chain is unkeyed: anyone can recompute it over records they
//! changed, and over a stream they took records out of. A sealed primary's
//! log carries keyed beacons over its chain — the first at its very start,
//! then one at every sync — and a replica holding the keys checks each one
//! the stream brings against its own chain under the store's integrity key,
//! as a store's open checks its log's, and applies only what an authentic
//! beacon covers (L-1778):
//!
//! - a beacon's MAC covers the hash the record before it carries, so the
//!   chain of everything the batch brings past what was applied is
//!   recomputed from the replica's own head before any beacon is checked
//!   against it, and a record that does not extend it refuses the batch
//!   there ([`ApplyError::ChainMismatch`]) with nothing of it applied: a
//!   beacon checked over the hashes a batch says its records have would
//!   authenticate records whose chain does not reach the head it was made
//!   over;
//! - a beacon that does not authenticate refuses the batch there, by name
//!   ([`ApplyError::ForgedBeacon`]), and only what the beacons before it
//!   cover is applied;
//! - the records after a batch's last beacon are held, not applied: the
//!   replica's next sequence stays at the first of them, so the next batch
//!   brings them again with the beacon that covers them — or refuses them at
//!   it — and no reader of the replica is served a record no beacon has
//!   authenticated, as a store's open drops what no beacon covers;
//! - a stream from its first record that does not begin with a beacon, that
//!   no beacon in the batch covers, and that holds a value marked sealed at
//!   rest — its beacons stripped and the chain recomputed, or a primary that
//!   keeps its log in memory, which writes none — is refused by name
//!   ([`ApplyError::Unbeaconed`]);
//! - a log opted in to encryption at rest begins with the records it
//!   adopted, in the clear, and the adoption beacon after them covers them
//!   (L-1855): a first batch of it that ends before that beacon holds no
//!   value sealed at rest, and is held, as any record no beacon covers yet
//!   is; the batch that brings the beacon applies them, their values in the
//!   clear with them. A value in the clear is admitted only where an
//!   authentic adoption beacon covers it, as a store's open admits it, and
//!   refused by name anywhere else ([`ApplyError::InTheClear`]), under a
//!   batch beacon too. Two streams look the same and are never covered: a
//!   primary's that holds no keys, and one whose beacons were taken out and
//!   whose values' marks of sealed at rest were cleared, as anyone can clear
//!   them. Each is held at every batch and never refused, nothing of it is
//!   applied, and [`AppliedReport::held`] is how the caller sees it.
//!
//! A replica holding the keys that cannot get the store's integrity key
//! checks no beacon, and applies nothing: the batch is refused by that name
//! ([`ApplyError::IntegrityKeyUnavailable`]). A replica with no keys checks
//! the chain alone.
//!
//! # A replica holding the keys asks a remote key manager at a batch's start
//!
//! A replica holding the keys opens each value it applies, and it applies
//! while it serves. Every remote realm a batch names has its keys resolved
//! at the batch's start and carried for its length (remediation plan M26):
//! a key the batch misses is taken from there, and is never fetched from a
//! key manager in the middle of the batch. A value whose key cannot be had
//! now — its tenant's key manager down at the batch's start — is applied
//! still sealed and opened where it is read (L-1676), so one tenant's key
//! manager holds up no other tenant's entries: its statements on the replica
//! are refused as unavailable until it answers.
//!
//! # Restore verification is independent of the writer
//!
//! [`verify_restore`] takes the ENTRIES and the restored store, and checks
//! the chain, the counts, and — decisively — that the restored log's head
//! hash equals the head recomputed from the source entries. The push's own
//! account of itself is never the evidence (the Lore lesson, applied to
//! backups).

use engram_log::{ChainVerify, CommitLog, Entry};
use engram_observe::{Canary, Gate, Registration, Subsystem, counted, sometimes};

use crate::{AtRestError, RecoverError, Store, key_view};

/// A follower over the commit-log stream.
pub struct Replica {
    store: Store,
    next_seq: u64,
    head_hash: [u8; 32],
    /// The sequence before which an applied record may hold a value in the
    /// clear, on a replica holding the keys: what an authentic adoption
    /// beacon of the stream covers, as a store's open admits it (remediation
    /// plan M20, L-1855). Zero until a batch brings one.
    clear_until: u64,
}

impl Default for Replica {
    fn default() -> Self {
        Self::new()
    }
}

/// What one apply batch did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AppliedReport {
    /// Entries applied by this call.
    pub applied: usize,
    /// Entries skipped as already-applied (retransmit overlap).
    pub skipped: usize,
    /// The replica's high-water sequence after the call (next expected).
    pub next_seq: u64,
    /// The highest commit timestamp applied so far.
    pub applied_ts: u64,
    /// Entries no authentic beacon of the batch covers, held rather than
    /// applied by a replica holding the keys (L-1778): those past its last
    /// beacon, and every one of a first batch that ends before any beacon and
    /// holds no value sealed at rest, which may be an opted-in log's start
    /// before its adoption beacon (L-1855). The next batch, from
    /// [`AppliedReport::next_seq`], brings them again, applied once a beacon
    /// after them covers them. A stream that never brings a beacon — its
    /// primary holds no keys and writes none, or its beacons and at-rest
    /// marks were taken out — is held so at every batch, never applied and
    /// never refused (L-2041): `applied` staying 0 while `held` takes the
    /// whole batch is the caller's only sign of it.
    pub held: usize,
}

/// Why an apply refused. The batch stops AT the refusing entry; everything
/// before it in the batch is applied and stays applied — on a replica
/// holding the keys, only as far as an authentic beacon before it covers,
/// and nothing of the batch where a variant says so.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ApplyError {
    /// A sequence past the expected one — a hole in the feed.
    Gap {
        /// The sequence the replica expected next.
        expected: u64,
        /// The sequence that arrived.
        found: u64,
    },
    /// The entry's hash does not extend the replica's chain — tampered, or a
    /// fork from a different history. On a replica holding the keys, the
    /// chain of what the batch brings past what was applied is recomputed
    /// before its beacons are checked against it, so a break there refuses
    /// the batch with nothing of it applied.
    ChainMismatch {
        /// The refusing entry's sequence.
        seq: u64,
    },
    /// The entry's payload does not decode.
    Malformed {
        /// The refusing entry's sequence.
        seq: u64,
    },
    /// The entry's value is sealed at rest and did not open on a replica
    /// holding the keys: its envelope did not authenticate, or no key exists
    /// for it. A key that cannot be had now refuses nothing here: the value
    /// is applied sealed and opened where it is read (L-1676).
    NotOpened {
        /// The refusing entry's sequence.
        seq: u64,
        /// Why its value did not open.
        error: AtRestError,
    },
    /// The entry holds a value in the clear, on a replica holding the keys,
    /// and no authentic adoption beacon of the stream covers it (remediation
    /// plan M20, L-1855): a store that seals at rest writes every value with
    /// something in it sealed, and only what an opt-in to encryption at rest
    /// adopted is in the clear, so a store without the keys wrote this one.
    /// Nothing of it is applied.
    InTheClear {
        /// The refusing entry's sequence.
        seq: u64,
    },
    /// A beacon the stream carries does not authenticate the replica's own
    /// chain under the store's integrity key, on a replica holding the keys
    /// (L-1778): the records before it were changed — the chain recomputed
    /// over them, as anyone can — or it was not written under these keys.
    /// Nothing it would cover is applied: the batch stops after the last
    /// beacon before it that authenticates.
    ForgedBeacon {
        /// The beacon's sequence.
        seq: u64,
    },
    /// A replica holding the keys could not get the store's integrity key,
    /// which it checks the stream's beacons with (L-1857): its key table or
    /// key manager did not produce it. No beacon could be checked, so nothing
    /// of the batch is applied; the batch applies once the key can be had.
    IntegrityKeyUnavailable {
        /// Why the key could not be had.
        error: AtRestError,
    },
    /// A stream from its first record that does not begin with a beacon, on
    /// a replica holding the keys (L-1778): a sealed log begins with one, so
    /// its beacons were taken out — the chain recomputed over what is left,
    /// as anyone can — or it is the stream of a primary that keeps its log in
    /// memory, which writes none — and no beacon in the batch covers its
    /// first records, one of which holds a value sealed at rest. Nothing of
    /// it is applied. A log opted in to encryption at rest begins with what
    /// it adopted, which holds no value sealed at rest: a first batch of it
    /// that ends before the adoption beacon after that is held, not refused
    /// (L-1855), and the batch that reaches the beacon applies it.
    Unbeaconed {
        /// The sequence the stream begins at.
        seq: u64,
    },
    /// The entry is committed at a timestamp past any a store's clock
    /// reaches ([`engram_log::COUNTER_LIMIT`], ledger L-2040): a crafted or
    /// damaged stream, whose replay would run the replica's clock off the end
    /// of a `u64`. Nothing of it is applied.
    PastTheClock {
        /// The refusing entry's sequence.
        seq: u64,
        /// The timestamp it carries.
        commit_ts: u64,
    },
    /// The entry commits below what the replica's segments cover (ledger
    /// L-1967, [`crate::RecoverError::BelowTheSegments`]): the replica's
    /// clock is past its primary's, and applied, the entry would be lost at
    /// its next open. Nothing of it is applied; the replica is seeded again
    /// from its primary.
    BelowTheSegments {
        /// The refusing entry's sequence.
        seq: u64,
        /// The primary's timestamp it carries.
        commit_ts: u64,
        /// What the replica's segments cover.
        covered: u64,
    },
}

impl std::fmt::Display for ApplyError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            ApplyError::Gap { expected, found } => {
                write!(
                    f,
                    "sequence gap: expected {expected}, got {found} — refusing to skip the hole"
                )
            }
            ApplyError::ChainMismatch { seq } => {
                write!(
                    f,
                    "entry {seq} does not extend this replica's chain (tamper or fork)"
                )
            }
            ApplyError::Malformed { seq } => write!(f, "entry {seq} has an undecodable payload"),
            ApplyError::NotOpened { seq, error } => write!(f, "entry {seq}'s value did not open: {error}"),
            ApplyError::InTheClear { seq } => write!(
                f,
                "entry {seq} holds a value in the clear, and no adoption beacon covers it: a store that seals at \
                 rest never writes one, and admits one only where an opt-in to encryption at rest adopted it, so \
                 a store without the keys wrote it — nothing of it was applied"
            ),
            ApplyError::ForgedBeacon { seq } => write!(
                f,
                "the beacon at entry {seq} does not authenticate this replica's chain under the store's keys: the \
                 records before it were changed, or it was written under other keys — nothing it would cover was \
                 applied"
            ),
            ApplyError::IntegrityKeyUnavailable { error } => write!(
                f,
                "this replica cannot check the stream's beacons: the store's integrity key, which they are checked \
                 with, could not be had ({error}) — nothing of the batch was applied"
            ),
            ApplyError::Unbeaconed { seq } => write!(
                f,
                "the stream from entry {seq} holds a value sealed at rest, yet it does not begin with the beacon a \
                 sealed log begins with and no beacon in the batch covers it: its beacons were taken out, the chain \
                 recomputed over what is left, or its primary keeps its log in memory and writes none — nothing of \
                 it was applied"
            ),
            ApplyError::PastTheClock { seq, commit_ts } => write!(
                f,
                "entry {seq} is committed at timestamp {commit_ts}, past any a store's clock reaches: a crafted or \
                 damaged stream — nothing of it was applied"
            ),
            ApplyError::BelowTheSegments { seq, commit_ts, covered } => write!(
                f,
                "entry {seq} commits at {commit_ts}, below what this replica's segments cover ({covered}): its \
                 clock is past its primary's, and the entry would be lost at its next open — nothing of it was \
                 applied; seed the replica again from its primary"
            ),
        }
    }
}

impl std::error::Error for ApplyError {}

impl Replica {
    /// An empty replica.
    pub fn new() -> Replica {
        Replica::over(Store::new())
    }

    /// An empty replica holding the keys the stream was sealed under: it
    /// opens each value it applies, where a replica with no keys keeps the
    /// ciphertext it cannot read. A value whose key cannot be had now is
    /// applied still sealed and opened where it is read (L-1676); one whose
    /// envelope does not authenticate, or that has no key, is refused
    /// ([`ApplyError::NotOpened`]).
    pub fn with_at_rest(at_rest: std::sync::Arc<crate::AtRest>) -> Replica {
        Replica::over(Store::with_at_rest(at_rest))
    }

    fn over(store: Store) -> Replica {
        Replica {
            store,
            next_seq: 0,
            head_hash: CommitLog::genesis_hash(),
            clear_until: 0,
        }
    }

    /// The read side. Reads see exactly what has been applied, at the
    /// primary's own timestamps.
    pub fn store(&self) -> &Store {
        &self.store
    }

    /// The next sequence this replica expects.
    pub fn next_seq(&self) -> u64 {
        self.next_seq
    }

    /// The highest commit timestamp applied (0 if nothing).
    pub fn applied_ts(&self) -> u64 {
        self.store.now_ts()
    }

    /// Whether a bookmark (a primary commit timestamp) is visible here.
    pub fn bookmark_satisfied(&self, bookmark_ts: u64) -> bool {
        self.applied_ts() >= bookmark_ts
    }

    /// Apply a batch from the primary's log stream. The remote keys of
    /// every realm it names are resolved first, before any entry is applied
    /// (see the module documentation).
    pub fn apply(&mut self, entries: &[Entry]) -> Result<AppliedReport, ApplyError> {
        // The replay of the batch: whatever realm it names, under one view
        // that each entry's apply runs inside.
        let _batch = key_view::install(key_view::every_realm_pass(
            self.store.at_rest().map(|a| a.as_ref()),
            crate::realms_named(entries),
        ));
        // How far a replica holding the keys applies the batch: as far as
        // its last authentic beacon covers, and where a beacon that does not
        // authenticate stops it (L-1778).
        let cover = self.covered(entries)?;
        if let Some(c) = cover {
            self.clear_until = self.clear_until.max(c.clear_until);
        }
        let mut applied = 0usize;
        let mut skipped = 0usize;
        let mut held = 0usize;
        for e in entries {
            if let Some(c) = cover.filter(|c| e.seq >= c.upto) {
                if let Some(seq) = c.forged {
                    return Err(ApplyError::ForgedBeacon { seq });
                }
                // PAST THE RUN'S END: a hole in the feed (ledger L-2044),
                // refused by name as a replica without the keys refuses it,
                // whether it comes after the covered prefix or before it.
                // Taken for held, it answered `held: 0` and named nothing.
                if e.seq >= c.end {
                    sometimes!("replica.refused a gap", true);
                    return Err(ApplyError::Gap {
                        expected: self.next_seq,
                        found: e.seq,
                    });
                }
                // No beacon covers it yet: the next batch, from here, brings
                // it again with the one that does — unless the batch also
                // brings a record past the run's end, a hole after what is
                // held, which is refused at the run's end.
                if let Some(past) = entries.iter().find(|x| x.seq >= c.end) {
                    sometimes!("replica.refused a gap", true);
                    return Err(ApplyError::Gap {
                        expected: c.end,
                        found: past.seq,
                    });
                }
                held = c.held;
                break;
            }
            if e.seq < self.next_seq {
                // Already applied — but "already applied" means THIS entry,
                // not "some entry at this sequence". A fork retransmitting a
                // different history at an old seq must refuse, not skip; the
                // identity check is against the replica's own log. (The fork
                // test found exactly this: the first cut skipped by sequence
                // alone and waved a divergent entry through.)
                let mine = self.store.log_tail(e.seq);
                match mine.first() {
                    Some(own) if own.hash == e.hash => {
                        sometimes!("replica.skipped already-applied", true);
                        skipped += 1;
                        continue;
                    }
                    _ => {
                        sometimes!("replica.refused a chain mismatch", true);
                        return Err(ApplyError::ChainMismatch { seq: e.seq });
                    }
                }
            }
            if e.seq > self.next_seq {
                sometimes!("replica.refused a gap", true);
                return Err(ApplyError::Gap {
                    expected: self.next_seq,
                    found: e.seq,
                });
            }
            let expect = CommitLog::chain_hash(&self.head_hash, e.seq, &e.header, &e.payload);
            if expect != e.hash {
                sometimes!("replica.refused a chain mismatch", true);
                return Err(ApplyError::ChainMismatch { seq: e.seq });
            }
            // A value in the clear is admitted only where an authentic
            // adoption beacon covers it, as a store's open admits it (M20).
            self.store.apply_replicated_admitting(e, e.seq < self.clear_until).map_err(|r| match r {
                RecoverError::AtRest { seq, error } => ApplyError::NotOpened { seq, error },
                RecoverError::InTheClear { seq } => ApplyError::InTheClear { seq },
                RecoverError::BelowTheSegments { seq, commit_ts, covered } => {
                    ApplyError::BelowTheSegments { seq, commit_ts, covered }
                }
                RecoverError::PastTheClock { seq, commit_ts } => ApplyError::PastTheClock { seq, commit_ts },
                _ => ApplyError::Malformed { seq: e.seq },
            })?;
            self.head_hash = e.hash;
            self.next_seq = e.seq + 1;
            applied += 1;
            counted!("replica.entries applied");
        }
        Ok(AppliedReport {
            applied,
            skipped,
            next_seq: self.next_seq,
            applied_ts: self.applied_ts(),
            held,
        })
    }

    /// How far a replica holding the keys applies what `entries` brings
    /// that it has not applied — the run from its next sequence on — checked
    /// against its own chain under the store's integrity key, as a store's
    /// open checks its log's (L-1778). That chain is recomputed from the
    /// replica's head first, and a record that does not extend it refuses
    /// the batch there, with nothing of it applied
    /// ([`ApplyError::ChainMismatch`]): a beacon is checked over the hash the
    /// record before it carries, which is the chain's only once the chain is
    /// recomputed. A beacon covers the chain before it,
    /// so the run is applied as far as its last authentic beacon covers, and
    /// what follows is held for a later batch's beacon to cover, as a
    /// store's open drops what no beacon covers. A beacon that does not
    /// authenticate — the records before it were changed, the chain
    /// recomputed over them as anyone can, or it was not written under these
    /// keys — stops the run after what the beacons before it cover, and
    /// refuses the batch there. A run from the stream's first record that no
    /// beacon covers at all, that does not begin with one, and that holds a
    /// value sealed at rest, is refused whole: a sealed log begins with a
    /// beacon, so its beacons were taken out, or its primary writes none. One
    /// that holds none may be the start of a log opted in to encryption at
    /// rest, which begins with what it adopted, in the clear, and the
    /// adoption beacon after it covers that (L-1855): it is held, as any
    /// record no beacon covers yet is. Also says up to which sequence the
    /// run's adoption beacon admits a value in the clear. `None` on a
    /// replica with no keys, which cannot check a beacon, and for a batch
    /// that brings nothing past what was applied.
    fn covered(&self, entries: &[Entry]) -> Result<Option<Cover>, ApplyError> {
        let Some(ar) = self.store.at_rest() else {
            return Ok(None);
        };
        // The run of new records from the next sequence, in order: an entry
        // past its end, after a hole, is refused by the apply itself as a
        // gap ([`Cover::end`]).
        let Some(start) = entries.iter().position(|e| e.seq == self.next_seq) else {
            return Ok(None);
        };
        let run = entries[start..]
            .iter()
            .zip(self.next_seq..)
            .take_while(|(e, seq)| e.seq == *seq)
            .count();
        let run = &entries[start..start + run];
        // The beacons are checked against this replica's own chain, and a
        // beacon's MAC covers the hash the record before it carries, so the
        // run's chain is recomputed from the replica's head before any beacon
        // is checked (`walk_beacons` takes only the run
        // `engram_log::VerifiedRun::verify` built, ledger L-2045). Checked over the hashes the batch says its
        // records have, a beacon after a break authenticated records whose
        // chain does not reach the head it was made over, and they were
        // applied until the apply met the break. So a break anywhere in the
        // run refuses the batch there, with nothing of it applied.
        let anchor = engram_log::WalAnchor {
            first_seq: self.next_seq,
            prev_hash: self.head_hash,
        };
        let verified = match engram_log::VerifiedRun::verify(anchor, run) {
            Ok(verified) => verified,
            Err(fault) => {
                sometimes!("replica.refused a chain mismatch", true);
                counted!("replica.batches refused whole for a break in their chain");
                let seq = match fault {
                    engram_log::ChainFault::Broken { seq } => seq,
                    engram_log::ChainFault::SequenceGap { found, .. } => found,
                };
                return Err(ApplyError::ChainMismatch { seq });
            }
        };
        // Without the integrity key no beacon can be checked, so nothing is
        // applied; refused as that, not as an entry whose value did not open.
        let mac = ar.beacon_mac().map_err(|error| ApplyError::IntegrityKeyUnavailable { error })?;
        // The sequence before which the run's last authentic adoption beacon
        // admits a value in the clear, as a store's open admits it.
        let clear_until = |walk: &engram_log::BeaconWalk| self.next_seq + walk.adopted as u64;
        let walk = match engram_log::walk_beacons(&verified, &*mac) {
            Ok(walk) => walk,
            Err(forged) => {
                counted!("replica.batches stopped at a beacon that did not authenticate");
                let before = run.iter().position(|e| e.seq == forged.seq).unwrap_or(run.len());
                let walk = engram_log::walk_beacons(&verified.prefix(before), &*mac).ok();
                return Ok(Some(Cover {
                    upto: self.next_seq + walk.map_or(0, |w| w.covered) as u64,
                    end: self.next_seq + run.len() as u64,
                    forged: Some(forged.seq),
                    held: 0,
                    clear_until: walk.map_or(self.next_seq, |w| clear_until(&w)),
                }));
            }
        };
        if self.next_seq == 0 && walk.covered == 0 && !engram_log::is_beacon(&run[0].header) {
            // A log opted in to encryption at rest begins with the records it
            // adopted, in the clear, and its first beacon is the adoption
            // beacon after them (L-1855): a run of it that ends before that
            // beacon is held for it below, as any record no beacon covers yet
            // is. A run holding a value sealed at rest is no such log's: what
            // an opt-in adopts holds none (`Store::authenticate_log`), and
            // the log of a store that seals begins with a beacon — so its
            // beacons were taken out, or its primary writes none.
            if run.iter().any(|e| Store::decode_log_payload(&e.payload).is_some_and(|(_, _, sealed)| sealed)) {
                counted!("replica.streams refused for no beacon at their start");
                return Err(ApplyError::Unbeaconed { seq: 0 });
            }
        }
        let held = run.len() - walk.covered;
        if held > 0 {
            counted!("replica.entries held for a beacon to cover them", held as u64);
        }
        Ok(Some(Cover {
            upto: self.next_seq + walk.covered as u64,
            end: self.next_seq + run.len() as u64,
            forged: None,
            held,
            clear_until: clear_until(&walk),
        }))
    }
}

/// How far a replica holding the keys applies a batch ([`Replica::covered`]).
#[derive(Debug, Clone, Copy)]
struct Cover {
    /// The first sequence of the batch it does not apply.
    upto: u64,
    /// The first sequence past the batch's run of consecutive records from
    /// the replica's next: a record of the batch at or past it lies after a
    /// hole, and is refused as a gap (ledger L-2044).
    end: u64,
    /// The beacon there that did not authenticate, if one did not.
    forged: Option<u64>,
    /// How many records from `upto` on no beacon covers yet.
    held: usize,
    /// The sequence before which a record may hold a value in the clear:
    /// what the run's last authentic adoption beacon covers, or the run's
    /// first sequence when it brings none.
    clear_until: u64,
}

/// Point-in-time recovery: rebuild the state as of commit timestamp `ts`.
///
/// The recovered prefix must actually BE a prefix — commit timestamps are
/// monotone in the log by construction, and an out-of-order stamp means the
/// entries are not this store's log, which is a refusal rather than a sort.
pub fn recover_to(entries: &[Entry], ts: u64) -> Result<Store, RecoverError> {
    let cut = entries.partition_point(|e| e.header.commit_ts <= ts);
    if let Some(bad) = entries[..cut]
        .iter()
        .zip(entries[..cut].iter().skip(1))
        .find(|(a, b)| a.header.commit_ts > b.header.commit_ts)
    {
        return Err(RecoverError::MalformedPayload { seq: bad.1.seq });
    }
    counted!("replica.pitr recoveries");
    Store::recover(&entries[..cut])
}

/// A restore verification verdict — reached from the SOURCE ENTRIES and the
/// restored store only, never from the restorer's own report.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RestoreVerdict {
    /// The restored store's log matches the source chain exactly.
    Faithful {
        /// Entries verified.
        entries: u64,
    },
    /// The source chain itself does not verify.
    SourceBroken {
        /// Where.
        seq: u64,
    },
    /// The restored store holds a different history.
    Diverged {
        /// The source's entry count.
        source_entries: u64,
        /// The restored store's entry count.
        restored_entries: u64,
        /// Whether the head hashes matched (counts can agree while content
        /// does not — the head is the decisive check).
        heads_match: bool,
    },
}

/// Verify a restore independently.
pub fn verify_restore(source: &[Entry], restored: &Store) -> RestoreVerdict {
    let (source_len, source_head) = match CommitLog::verify_entries(source) {
        ChainVerify::Intact { len, head } => (len, head),
        ChainVerify::Broken { seq } | ChainVerify::SequenceGap { expected: seq, .. } => {
            sometimes!("restore.verifier refused", true);
            return RestoreVerdict::SourceBroken { seq };
        }
    };
    let restored_len = restored.log_len();
    let restored_head = restored.log_head();
    if restored_len != source_len || restored_head != source_head {
        sometimes!("restore.verifier refused", true);
        return RestoreVerdict::Diverged {
            source_entries: source_len,
            restored_entries: restored_len,
            heads_match: restored_head == source_head,
        };
    }
    counted!("replica.restores verified");
    RestoreVerdict::Faithful {
        entries: source_len,
    }
}

// ─── D3 registration ────────────────────────────────────────────────────────

/// Replication and restore, as a registered subsystem.
pub struct Replication;

impl Subsystem for Replication {
    const NAME: &'static str = "replica";

    fn register() -> Registration {
        Registration::new()
            .crash_point("replica.between_verify_and_apply")
            .sometimes("replica.refused a gap")
            .sometimes("replica.refused a chain mismatch")
            .sometimes("replica.skipped already-applied")
            .sometimes("restore.verifier refused")
            .counter("replica.entries applied")
            .counter("replica.batches stopped at a beacon that did not authenticate")
            .counter("replica.batches refused whole for a break in their chain")
            .counter("replica.entries held for a beacon to cover them")
            .counter("replica.streams refused for no beacon at their start")
            .counter("replica.pitr recoveries")
            .counter("replica.restores verified")
            .gate(
                Gate::new(
                    "a replica never skips a hole",
                    Canary::new("d3-a-replica-skips-a-hole"),
                ),
            )
            .gate(
                Gate::new(
                    "the chain is verified at APPLY, against the replica's own head",
                    Canary::new("d3-a-replica-trusts-an-entrys-stored-hash"),
                ),
            )
            .gate(
                Gate::new(
                    "restore verification is independent of the restorer",
                    Canary::new("d3-a-restore-is-verified-from-its-source-alone"),
                ),
            )
            .gate(
                Gate::new(
                    "a batch opens its values from the keys it resolved at its start, and never asks a remote key \
                     manager mid-batch",
                    Canary::new("d3-a-replica-batch-resolves-nothing-at-its-start"),
                ),
            )
    }
}
