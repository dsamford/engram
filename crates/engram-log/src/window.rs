//! A history purge of the records a log holds in memory alone (ledger
//! L-1712).
//!
//! A log keeps records in memory that no file of it holds: a paged store's
//! change-feed window below its checkpoint (`--keep-full-log`, `--cdc-retain`
//! on a paged server), and the whole log of a store with no file at all. A
//! history purge takes out of memory what it drops from the store — a
//! shredded realm's records, a dropped namespace's, and the versions its
//! compaction retired of the graphs it purges, a shredded column's values
//! among them — and it let the whole window go to do so: every other tenant
//! lost its windowed history with it. A [`WindowRewrite`] keeps what the
//! purge does not take, as a data directory's purge rewrites its file
//! ([`crate::LogRewrite`]); the caller says what that is:
//!
//! - the records are offered in order, each kept or dropped, by a caller that
//!   copies them out a part at a time and judges them outside the log's lock
//!   ([`WindowRewrite::offer`]). What is offered is hashed there too, and each
//!   tenant's new sequence numbers are worked out there, so the lock is held
//!   at the end only to move the kept records into place;
//! - the kept records are numbered again, packed up against the window's end,
//!   so every record from there on — those the file holds, and those
//!   appended meanwhile — keeps its number and its hash, and the log's length
//!   does not move. They are chained again from the hash before the window;
//!   the record at the window's end chains from the hash it was appended
//!   after, which the log keeps as the point its chain restarts at
//!   ([`crate::CommitLog::verify`] reads across it, and a checkpoint at it
//!   anchors its file there);
//! - each commit's `continues` bits are made again: the last record kept of a
//!   commit closes it;
//! - each tenant a dropped record was of has the purge noted
//!   ([`crate::CommitLog::purged_after`], counted by
//!   [`crate::CommitLog::released_after`] as a release) when the record is
//!   one its change feed reads, at the point the caller names: at least the
//!   record's own commit, and, for a version a newer one superseded, the
//!   commit of that newer one, whose change the feed could no longer tell
//!   from a creation. A position of that tenant's from before it, or inside
//!   its commit, is refused, and one of a tenant the purge took nothing of is
//!   answered as it was. A record no feed reads — a counter written over and
//!   over — refuses no position when it goes;
//! - a release of the log's oldest records that lands while the records are
//!   judged takes them as it would have ([`WindowRewrite::released_to`]).
//!
//! A beacon is never kept: one in the window MACs a chain that is no more,
//! and the file's own beacons cover what the file holds.

use std::collections::{BTreeMap, BTreeSet};

use engram_observe::counted;

use crate::{CommitLog, Entry, Namespace, Realm, RoutingHeader, entry_hash, is_beacon, payload_digest};

/// A record a [`WindowRewrite`] keeps: where it stood, its header with its
/// `continues` bit made again, its payload's digest, and — once the rewrite
/// is finished — its hash in the new chain.
#[derive(Debug, Clone)]
struct Kept {
    seq: u64,
    header: RoutingHeader,
    digest: [u8; 32],
    hash: [u8; 32],
}

/// A rewrite of the records a [`CommitLog`] holds in memory alone, without
/// some of them ([`CommitLog::begin_window_rewrite`]): see the module.
#[derive(Debug)]
pub struct WindowRewrite {
    /// The first record the window held when the rewrite began.
    from: u64,
    /// One past the window's last record: where the records the rewrite
    /// leaves as they are begin.
    upto: u64,
    /// The chain hash before `from` when the rewrite began.
    base: [u8; 32],
    /// The next record due to be offered.
    read: u64,
    kept: Vec<Kept>,
    /// The last record kept, its `continues` bit still to be decided by
    /// whether more of its commit is kept.
    pending: Option<Kept>,
    dropped: u64,
    /// For each tenant a dropped record a change feed reads was of, the
    /// point its release is noted at: the newest the caller named.
    noted: BTreeMap<(Realm, Namespace), u64>,
    /// Every tenant a record offered was of: whose sequence numbers the
    /// install puts in place again, and no other's.
    tenants: BTreeSet<(Realm, Namespace)>,
    /// The tenant of the record offered last, so a run of one tenant's
    /// records is looked up once.
    last_tenant: Option<(Realm, Namespace)>,
    /// Each tenant's kept records, by their new sequence numbers, ascending:
    /// worked out by [`WindowRewrite::finish`], outside the log's lock.
    fresh: BTreeMap<(Realm, Namespace), Vec<u64>>,
    finished: bool,
}

/// What [`CommitLog::install_window_rewrite`] did.
#[derive(Debug, Default)]
pub struct WindowInstalled {
    /// Records of the window it kept.
    pub kept: u64,
    /// Records of the window it dropped.
    pub dropped: u64,
    /// The payloads of the records dropped, for the caller to let go of once
    /// it has let go of the log's lock: freeing a large window's payloads is
    /// work no writer need wait on.
    pub gone: Vec<Vec<u8>>,
}

impl WindowRewrite {
    /// The next record due to be offered.
    #[must_use]
    pub fn next_due(&self) -> u64 {
        self.read
    }

    /// One past the window's last record.
    #[must_use]
    pub fn upto(&self) -> u64 {
        self.upto
    }

    /// Records of the window kept so far.
    #[must_use]
    pub fn kept(&self) -> u64 {
        self.kept.len() as u64 + u64::from(self.pending.is_some())
    }

    /// Records of the window dropped so far, beacons among them.
    #[must_use]
    pub fn dropped(&self) -> u64 {
        self.dropped
    }

    /// Offer the window's next record, `e`, kept or not — a beacon is never
    /// kept, whatever `keep` says. `noted_at`: dropped, where its tenant's
    /// purge is noted ([`CommitLog::purged_after`]) — for a record a
    /// reader of the tenant's changes reads, a commit timestamp at or after
    /// its own, past which the feed reads nothing whose meaning its going
    /// changed; `None` for one no such reader reads, an internal counter
    /// written over and over, say, which refuses no position of the
    /// tenant's when it goes. Refused for a record out of order, or past the
    /// window.
    pub fn offer(&mut self, e: &Entry, keep: bool, noted_at: Option<u64>) -> Result<(), String> {
        if e.seq != self.read || e.seq >= self.upto {
            return Err(format!(
                "a rewrite of the log's window was offered record {} where record {} was due, of the window's {} to {}",
                e.seq, self.read, self.from, self.upto
            ));
        }
        self.read += 1;
        let tenant = (e.header.realm, e.header.namespace);
        if self.last_tenant != Some(tenant) {
            self.tenants.insert(tenant);
            self.last_tenant = Some(tenant);
        }
        if keep && !is_beacon(&e.header) {
            if let Some(mut p) = self.pending.take() {
                p.header.continues = true;
                self.kept.push(p);
            }
            self.pending = Some(Kept {
                seq: e.seq,
                header: e.header,
                digest: payload_digest(&e.payload),
                hash: [0; 32],
            });
        } else {
            self.dropped += 1;
            if let Some(at) = noted_at {
                let at = at.max(e.header.commit_ts);
                let noted = self.noted.entry(tenant).or_insert(at);
                *noted = (*noted).max(at);
            }
        }
        if !e.header.continues {
            self.close_pending();
        }
        Ok(())
    }

    /// The log released its records below `seq` from memory while they were
    /// being offered: the ones not yet offered are passed over, as the
    /// release took them. A release takes whole commits, so the commit of a
    /// record kept before them ends below `seq`, and the record is closed.
    pub fn released_to(&mut self, seq: u64) {
        let seq = seq.min(self.upto);
        if seq > self.read {
            self.close_pending();
            self.read = seq;
        }
    }

    fn close_pending(&mut self) {
        if let Some(mut p) = self.pending.take() {
            p.header.continues = false;
            self.kept.push(p);
        }
    }

    /// Number and chain the kept records again, and list each tenant's by
    /// their new numbers, outside the log's lock: the last of them ends at
    /// the window's end, and the first follows the hash before the window.
    /// Refused unless every record of the window was offered, or passed over
    /// as released, and the last commit offered ended.
    pub fn finish(&mut self) -> Result<(), String> {
        if self.read != self.upto {
            return Err(format!(
                "a rewrite of the log's window was finished at record {} of the window's {} to {}",
                self.read, self.from, self.upto
            ));
        }
        if self.pending.is_some() {
            return Err("the records a rewrite of the log's window was offered end inside a commit".into());
        }
        let first = self.upto - self.kept.len() as u64;
        let mut prev = self.base;
        for (i, k) in self.kept.iter_mut().enumerate() {
            k.hash = entry_hash(&prev, first + i as u64, &k.header, &k.digest);
            prev = k.hash;
            self.fresh
                .entry((k.header.realm, k.header.namespace))
                .or_default()
                .push(first + i as u64);
        }
        self.finished = true;
        Ok(())
    }
}

impl CommitLog {
    /// The sequence below which this log holds records in memory alone: the
    /// first its durable sink's file holds, or, with no sink, the log's
    /// length — every record it holds. What a history purge's rewrite of the
    /// window may renumber ([`CommitLog::begin_window_rewrite`]), since no
    /// file holds those records under their numbers.
    #[must_use]
    pub fn memory_only_below(&self) -> u64 {
        if self.sink.is_some() {
            self.file_from.max(self.truncated)
        } else {
            self.commit_start_at_or_below(self.len())
        }
    }

    /// Begin a [`WindowRewrite`] of the records this log holds in memory
    /// alone, `first_seq()` up to [`CommitLog::memory_only_below`]; `None`
    /// when it holds none.
    #[must_use]
    pub fn begin_window_rewrite(&self) -> Option<WindowRewrite> {
        let (from, upto) = (self.truncated, self.memory_only_below());
        (from < upto).then(|| WindowRewrite {
            from,
            upto,
            base: self.truncated_head.unwrap_or_else(crate::genesis_hash),
            read: from,
            kept: Vec::new(),
            pending: None,
            dropped: 0,
            noted: BTreeMap::new(),
            tenants: BTreeSet::new(),
            last_tenant: None,
            fresh: BTreeMap::new(),
            finished: false,
        })
    }

    /// Put a finished [`WindowRewrite`] in place, under whatever lock guards
    /// this log: the window's records still held in memory are replaced by
    /// those it kept, numbered and chained again up to the window's end, and
    /// each dropped record's tenant has the purge noted where the rewrite was
    /// told. Records released from memory since the rewrite began are
    /// passed over, and so is a window that holds nothing the rewrite
    /// dropped. The log's length does not move, nor does any record from the
    /// window's end on.
    ///
    /// The work under the lock is one pass over the window's records still
    /// held, moving each kept one's payload into place, and one shift of the
    /// records after the window; each tenant's index is put in place from
    /// what [`WindowRewrite::finish`] worked out, and only the tenants the
    /// window held are touched. Nothing the size of the whole log is
    /// allocated.
    ///
    /// Refused for a rewrite not finished, or for a log whose window no
    /// longer begins where the rewrite's did or after: a log renumbered since
    /// ([`CommitLog::install_rewrite`]), whose records the rewrite never saw.
    pub fn install_window_rewrite(&mut self, rw: WindowRewrite) -> Result<WindowInstalled, String> {
        if !rw.finished {
            return Err("a rewrite of the log's window was installed before it was finished".into());
        }
        let now = self.truncated;
        if now < rw.from || self.memory_only_below() < rw.upto {
            return Err(format!(
                "the log's window moved under its rewrite: it holds {now} to {}, and the rewrite was of {} to {}",
                self.memory_only_below(),
                rw.from,
                rw.upto
            ));
        }
        if now >= rw.upto {
            // A release since took the whole window.
            return Ok(WindowInstalled::default());
        }
        let k = rw.kept.len();
        // Kept records a release since took: they lead the new chain, released.
        let k0 = rw.kept.partition_point(|r| r.seq < now);
        // The window's records still held: the first `held` of the log's.
        let held = (rw.upto - now) as usize;
        let dropped = held as u64 - (k - k0) as u64;
        if dropped == 0 {
            return Ok(WindowInstalled::default());
        }
        let first = rw.upto - k as u64;
        let head_before = if k0 > 0 { rw.kept[k0 - 1].hash } else { rw.base };
        // The records from the window's end on chain from the hash the last
        // record of the window carried — or, where an earlier rewrite of the
        // window ended at the same place, from the one that rewrite kept.
        let restart = match self.chain_restart {
            Some((at, prev)) if at == rw.upto => prev,
            _ => self.entries[held - 1].hash,
        };
        // The kept records, each one's payload moved out of its old place,
        // and the dropped ones' payloads, to be freed outside the lock.
        let mut window: Vec<Entry> = Vec::with_capacity(k - k0);
        let mut gone = Vec::with_capacity(dropped as usize);
        let mut next = k0;
        for e in &mut self.entries[..held] {
            let payload = std::mem::take(&mut e.payload);
            match rw.kept.get(next) {
                Some(r) if r.seq == e.seq => {
                    window.push(Entry {
                        seq: first + next as u64,
                        header: r.header,
                        payload,
                        hash: r.hash,
                    });
                    next += 1;
                }
                _ => gone.push(payload),
            }
        }
        debug_assert_eq!(next, k, "every kept record was found in the window");
        // The window's old places replaced by its kept records: one shift of
        // the records after it, in place.
        drop(self.entries.splice(..held, window));
        // Each tenant's sequence numbers: the window's again, then the rest.
        // A kept record a release since took is no longer held.
        let still_held = first + k0 as u64;
        for tenant in &rw.tenants {
            let fresh = rw.fresh.get(tenant).map_or(&[][..], |s| &s[s.partition_point(|q| *q < still_held)..]);
            let emptied = match self.by_tenant.get_mut(tenant) {
                Some(seqs) => {
                    let cut = seqs.partition_point(|q| *q < rw.upto);
                    drop(seqs.splice(..cut, fresh.iter().copied()));
                    seqs.is_empty()
                }
                None => {
                    debug_assert!(fresh.is_empty(), "a kept record's tenant had no index");
                    false
                }
            };
            if emptied {
                self.by_tenant.remove(tenant);
            }
        }
        // Purged for its tenant: a position of the tenant's before the point
        // noted, or inside its commit, can no longer be answered
        // (`released_after`, `purged_after`).
        for (tenant, at) in rw.noted {
            let noted = self.purged_by_tenant.entry(tenant).or_insert(at);
            *noted = (*noted).max(at);
        }
        self.truncated = still_held;
        self.bytes.holds_now(&self.entries, self.len());
        self.truncated_head = Some(head_before);
        self.chain_restart = Some((rw.upto, restart));
        counted!("log.records a purge dropped from the window in memory", dropped);
        Ok(WindowInstalled {
            kept: (k - k0) as u64,
            dropped,
            gone,
        })
    }
}
