//! Exactly-once follower replays (ledger L-2349): a write a follower replays from a durable log of another engine's
//! committed writes is applied once, however often the log delivers it.
//!
//! A follower consumes the log at least once: one that applied a write and then stopped before it recorded its place
//! is given the write again. Engram keeps, per stream, which sequence numbers it has applied, IN THE COMMIT THAT
//! APPLIES THEM, so a replay of one already applied is told so and runs nothing.
//!
//! | row  | kv key                                             | value                                         |
//! |------|----------------------------------------------------|-----------------------------------------------|
//! | mark | `"follower:m\0" ‖ digest(issuer, subject, stream)` | `below`, `first`, then issuer, subject, stream |
//! | seq  | `"follower:s\0" ‖ digest ‖ seq (u64 BE)`           | `1`                                           |
//!
//! - A seq is applied when it is under the mark's `below` (every seq under it is), or when its own row exists.
//! - A replay's check reads its seq row THROUGH ITS TRANSACTION, a miss recorded with a hit, so two copies of one seq
//!   in flight (a consumer handed over during a roll, the old one still applying) both find it absent, both write it,
//!   and validation aborts the later commit; its retry finds the row. Exactly once without a lock.
//! - The mark is read WITHOUT recording: an advance moves it every few seconds, and a recorded read would abort every
//!   replay in flight each time. Nothing is lost by it: a follower advances only to the place it has committed, below
//!   every replay still in flight, and a replay under the mark is applied however its check read the mark.
//! - Seq rows are inserted, never updated, so two replays of different seqs never conflict. An advance
//!   ([`Graph::follower_advance`]) raises the mark and deletes, in one commit, the rows from the mark it found to the
//!   one it writes: the rows live only between an apply and the follower's next advance. It walks those rows alone,
//!   never the rows earlier advances cleared, which the sealed segments keep as deleted keys until a full compaction.
//! - The one row an advance can leave under its mark is a replay's of a seq it passed with no row, committed after
//!   it: a copy still in flight when the follower advanced past it, as in a consumer's handover. Neither commit reads
//!   what the other writes, so both commit, and no later advance walks back to the row. It is inert: the mark answers
//!   for that seq first, a mark never falls, and a second copy is answered as applied. The advance counted the seq as
//!   passed with no row (`engram_follower_seqs_advanced_past_unapplied_total`), so the count bounds such rows.
//! - The digest is keyed by the namespace's own name key wherever the store seals at rest
//!   (`Graph::marker_hasher`), as a constraint marker's and an imported identity's are, so no principal or stream
//!   name is plaintext in a key; the mark's value, which names them for [`Graph::follower_streams`], is sealed with
//!   every other value.
//! - The rows are kv rows: they change no node, no membership and no property column, so a step that writes only them
//!   carries the cached columns (ledger L-2352).
//!
//! Who may replay is the server's to decide (the `follower:<realm>` role); the stream is always the caller's own, its
//! identity part of the digest, so one principal cannot read or move another's stream.

use engram_observe::counted;
use engram_store::StoredValue;

use crate::{ACTIVE_TXN, Graph, GraphError, TXN_TOUCHED};

/// The kv tag of a stream's mark row.
const MARK_TAG: &[u8] = b"follower:m\0";
/// The kv tag of an applied seq's row.
const SEQ_TAG: &[u8] = b"follower:s\0";
/// The longest stream name accepted.
pub const MAX_STREAM_BYTES: usize = 256;

/// One principal's follower stream: the digest its rows are keyed by, and the names that make it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FollowerStream {
    digest: [u8; 16],
    /// The principal's identity provider.
    pub issuer: String,
    /// The principal's subject at that provider.
    pub subject: String,
    /// The stream's name, the follower's own (a topic, say).
    pub stream: String,
}

/// Where a stream stands, as its mark row holds it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FollowerStanding {
    /// The principal's identity provider.
    pub issuer: String,
    /// The principal's subject.
    pub subject: String,
    /// The stream.
    pub stream: String,
    /// Every seq under this is applied; 0 before the first advance.
    pub below: u64,
    /// The lowest seq the stream has applied.
    pub first: u64,
    /// Seqs applied at or above `below`, each a row until the next advance.
    pub pending: u64,
}

/// What an advance did.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FollowerAdvance {
    /// The stream's `below` after it.
    pub below: u64,
    /// Whether it raised the mark: an advance to a place at or under the mark is a no-op.
    pub moved: bool,
    /// Seq rows it deleted, now under the mark.
    pub cleared: u64,
    /// Seqs it passed with no row: under the mark now, and never applied. The engine's view of a gap in the log.
    pub unapplied: u64,
}

/// A mark row's value.
#[derive(Clone, Debug, PartialEq, Eq)]
struct Mark {
    below: u64,
    first: u64,
    issuer: String,
    subject: String,
    stream: String,
}

impl Mark {
    fn encode(&self) -> Vec<u8> {
        let mut v = Vec::with_capacity(22 + self.issuer.len() + self.subject.len() + self.stream.len());
        v.extend_from_slice(&self.below.to_be_bytes());
        v.extend_from_slice(&self.first.to_be_bytes());
        for s in [&self.issuer, &self.subject, &self.stream] {
            let n = u16::try_from(s.len()).unwrap_or(u16::MAX);
            v.extend_from_slice(&n.to_be_bytes());
            v.extend_from_slice(&s.as_bytes()[..usize::from(n)]);
        }
        v
    }

    fn decode(v: &[u8]) -> Result<Mark, GraphError> {
        let corrupt = || GraphError::Corrupt("a follower stream's mark row does not decode".into());
        let u64_at = |at: usize| v.get(at..at + 8).and_then(|b| b.try_into().ok()).map(u64::from_be_bytes);
        let (below, first) = (u64_at(0).ok_or_else(corrupt)?, u64_at(8).ok_or_else(corrupt)?);
        let mut at = 16;
        let mut names = Vec::with_capacity(3);
        for _ in 0..3 {
            let n = v.get(at..at + 2).ok_or_else(corrupt)?;
            let n = usize::from(u16::from_be_bytes([n[0], n[1]]));
            let s = v.get(at + 2..at + 2 + n).ok_or_else(corrupt)?;
            names.push(String::from_utf8(s.to_vec()).map_err(|_| corrupt())?);
            at += 2 + n;
        }
        let stream = names.pop().ok_or_else(corrupt)?;
        let subject = names.pop().ok_or_else(corrupt)?;
        let issuer = names.pop().ok_or_else(corrupt)?;
        Ok(Mark { below, first, issuer, subject, stream })
    }
}

fn mark_key(digest: &[u8; 16]) -> Vec<u8> {
    let mut k = Vec::with_capacity(MARK_TAG.len() + 16);
    k.extend_from_slice(MARK_TAG);
    k.extend_from_slice(digest);
    k
}

fn seq_prefix(digest: &[u8; 16]) -> Vec<u8> {
    let mut k = Vec::with_capacity(SEQ_TAG.len() + 24);
    k.extend_from_slice(SEQ_TAG);
    k.extend_from_slice(digest);
    k
}

fn seq_key(digest: &[u8; 16], seq: u64) -> Vec<u8> {
    let mut k = seq_prefix(digest);
    k.extend_from_slice(&seq.to_be_bytes());
    k
}

/// The seq a seq row's key names.
fn seq_of(key: &[u8]) -> Option<u64> {
    let tail = key.len().checked_sub(8)?;
    key.get(tail..).and_then(|b| b.try_into().ok()).map(u64::from_be_bytes)
}

std::thread_local! {
    /// The follower (issuer, subject) this thread's statement acts for, set by the server around a statement of a
    /// session that holds the follower role ([`with_follower`]).
    static FOLLOWER: std::cell::RefCell<Option<(String, String)>> = const { std::cell::RefCell::new(None) };
}

/// Run `f` with `who`, an (issuer, subject), as the follower its statements' follower procedures act for (ledger
/// L-2349). The server sets it only for a session holding the follower role of its graph's realm; `None`, the
/// default, refuses them. The one before is put back when `f` returns or unwinds.
pub fn with_follower<R>(who: Option<(String, String)>, f: impl FnOnce() -> R) -> R {
    struct Restore(Option<Option<(String, String)>>);
    impl Drop for Restore {
        fn drop(&mut self) {
            if let Some(before) = self.0.take() {
                FOLLOWER.with(|c| *c.borrow_mut() = before);
            }
        }
    }
    let _restore = Restore(Some(FOLLOWER.with(|c| c.replace(who))));
    f()
}

/// The follower this thread's statement acts for, if [`with_follower`] set one.
pub(crate) fn current_follower() -> Option<(String, String)> {
    FOLLOWER.with(|c| c.borrow().clone())
}

std::thread_local! {
    /// Whether this thread's statement is one of a follower replay's (ledger L-2378), set by the server around each
    /// statement of a transaction whose BEGIN named `engram.follower` ([`with_replay`]).
    static REPLAY: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
    /// The lost entity this thread's replayed statement met, its kind and id (ledger L-2704): [`take_replay_lost`].
    static REPLAY_LOST: std::cell::Cell<Option<(&'static str, u64)>> = const { std::cell::Cell::new(None) };
}

/// Run `f` as a statement of a follower replay, or as none (ledger L-2378). A replay applies, in one transaction with
/// its seq's record, a write another engine committed: a `CALL { … } IN TRANSACTIONS` in it, which that engine ran
/// as an autocommit statement committing batch by batch, runs here as one `CALL { … }` of the replay's transaction,
/// so the replay stays all or nothing and exactly once. Inside any other explicit transaction the clause is refused,
/// as Neo4j refuses it. The flag before is put back when `f` returns or unwinds.
pub fn with_replay<R>(replay: bool, f: impl FnOnce() -> R) -> R {
    struct Restore(bool);
    impl Drop for Restore {
        fn drop(&mut self) {
            REPLAY.with(|c| c.set(self.0));
        }
    }
    let _restore = Restore(REPLAY.with(|c| c.replace(replay)));
    REPLAY_LOST.with(|c| c.set(None));
    f()
}

/// A replayed statement met an entity the store has lost (`Graph::met_a_lost_entity`, ledger L-2704). It is answered
/// the conflict its follower runs again, as any client's transaction is, and no run of it will end otherwise: the
/// follower stands still there, and what it is answered must say so. Nothing outside a replay.
pub(crate) fn note_replay_lost(what: &'static str, id: u64) {
    if in_replay() {
        counted!("graph.a follower's replay met an entity the store has lost");
        REPLAY_LOST.with(|c| c.set(Some((what, id))));
    }
}

/// The lost entity the statement [`with_replay`] last ran on this thread met, its kind and the store's id for it:
/// taken, so that it is said of that statement alone.
#[must_use]
pub fn take_replay_lost() -> Option<(&'static str, u64)> {
    REPLAY_LOST.with(std::cell::Cell::take)
}

/// Whether this thread's statement is one of a follower replay's ([`with_replay`]).
pub(crate) fn in_replay() -> bool {
    REPLAY.with(std::cell::Cell::get)
}

/// Why a stream name is refused before any row is read.
pub fn stream_refusal(stream: &str) -> Option<String> {
    if stream.is_empty() {
        return Some("a follower stream needs a name".into());
    }
    if stream.len() > MAX_STREAM_BYTES {
        return Some(format!("a follower stream's name is at most {MAX_STREAM_BYTES} bytes; this one is {}", stream.len()));
    }
    None
}

impl Graph {
    /// `stream` of the principal `issuer`/`subject`, its rows' digest computed: keyed by the namespace's name key
    /// wherever the store seals at rest (domain "follower"), an unkeyed BLAKE3 digest otherwise.
    pub fn follower_stream(&self, issuer: &str, subject: &str, stream: &str) -> Result<FollowerStream, GraphError> {
        if let Some(why) = stream_refusal(stream) {
            return Err(GraphError::BadPropertyValue(why));
        }
        // Each name framed by its length, so no two triples frame alike.
        let mut framed = Vec::with_capacity(24 + issuer.len() + subject.len() + stream.len());
        for s in [issuer, subject, stream] {
            framed.extend_from_slice(&(s.len() as u64).to_be_bytes());
            framed.extend_from_slice(s.as_bytes());
        }
        let digest: [u8; 16] = match self.marker_hasher()? {
            Some(h) => h.hash_bytes("follower", &framed),
            None => {
                let mut h = blake3::Hasher::new();
                h.update(b"engram-follower-stream-v1\0");
                h.update(&framed);
                h.finalize().as_bytes()[..16].try_into().expect("16")
            }
        };
        Ok(FollowerStream { digest, issuer: issuer.into(), subject: subject.into(), stream: stream.into() })
    }

    /// The stream's mark, as the transaction sees it (its own writes over the committed store), NOT recorded: see the
    /// module's notes.
    fn follower_mark_unrecorded(&self, s: &FollowerStream) -> Result<Option<Mark>, GraphError> {
        let key = mark_key(&s.digest);
        let bytes = ACTIVE_TXN.with(|t| match t.borrow().as_ref().and_then(|txn| txn.peek(&self.kv, &key)) {
            Some(own) => own,
            None => self.store.get(&self.kv, &key),
        });
        bytes.map(|b| Mark::decode(&b)).transpose()
    }

    /// The stream's mark, read through the transaction (recorded): what a write of the mark row stands on.
    fn follower_mark_recorded(&self, s: &FollowerStream) -> Result<Option<Mark>, GraphError> {
        self.store_get_w(&self.kv, &mark_key(&s.digest)).map(|b| Mark::decode(&b)).transpose()
    }

    fn follower_put_mark(&self, s: &FollowerStream, below: u64, first: u64) -> Result<(), GraphError> {
        let mark = Mark { below, first, issuer: s.issuer.clone(), subject: s.subject.clone(), stream: s.stream.clone() };
        self.store_put(&self.kv, &mark_key(&s.digest), StoredValue::Plain(mark.encode()))
            .map(|_| ())
            .map_err(GraphError::Store)
    }

    fn follower_needs_txn(&self, what: &str) -> Result<(), GraphError> {
        if self.in_txn() {
            Ok(())
        } else {
            Err(GraphError::Txn(format!("a follower replay's {what} runs inside its transaction")))
        }
    }

    /// Whether `seq` of `s` is already applied: under the mark, or its row present. Inside the replay's transaction
    /// only: the read of the seq row is recorded (a miss as a hit), so a second copy of the seq committing first
    /// aborts this one at validation, and its retry is told it is applied.
    pub fn follower_seq_applied(&self, s: &FollowerStream, seq: u64) -> Result<bool, GraphError> {
        self.follower_needs_txn("check")?;
        if self.follower_mark_unrecorded(s)?.is_some_and(|m| seq < m.below) {
            counted!("graph.follower a replay found under its stream's mark");
            return Ok(true);
        }
        let applied = self.store_get_w(&self.kv, &seq_key(&s.digest, seq)).is_some();
        if applied {
            counted!("graph.follower a replay found by its seq's row");
        }
        Ok(applied)
    }

    /// Record `seq` of `s` applied, in the replay's own transaction, so it is applied exactly when the replay is:
    /// its row, and the stream's mark row the first time (its `first` lowered when a lower seq applies).
    pub fn follower_note_applied(&self, s: &FollowerStream, seq: u64) -> Result<(), GraphError> {
        self.follower_needs_txn("record")?;
        self.store_put(&self.kv, &seq_key(&s.digest, seq), StoredValue::Plain(b"1".to_vec()))
            .map_err(GraphError::Store)?;
        // Read again, recorded, only where the mark row is written: two first applies of one stream then conflict,
        // and every later apply leaves the row alone.
        match self.follower_mark_unrecorded(s)? {
            Some(m) if seq >= m.first => {}
            _ => match self.follower_mark_recorded(s)? {
                None => self.follower_put_mark(s, 0, seq)?,
                Some(m) if seq < m.first => self.follower_put_mark(s, m.below, seq)?,
                Some(_) => {}
            },
        }
        counted!("graph.follower replays applied");
        Ok(())
    }

    /// Raise `s`'s mark so every seq at or under `applied_through` reads as applied, and delete the seq rows from its
    /// old mark up to the new one. MONOTONIC: an advance to a place at or under the mark changes nothing (counted).
    /// The seqs it passes that have no row are counted as `unapplied`, not refused: the follower moved past them, and
    /// they are the engine's view of a gap in its log. A follower calls it once it has committed its own place, so no
    /// replay of a seq it covers is still in flight; the range of seq rows is recorded all the same, so a replay
    /// committing a row in its window meanwhile sends the advance round again rather than leave the row behind. A
    /// replay that commits after it is the module doc's one row left under a mark.
    ///
    /// Runs in the caller's transaction, or one of its own, run again on a conflict.
    pub fn follower_advance(&self, s: &FollowerStream, applied_through: u64) -> Result<FollowerAdvance, GraphError> {
        if !self.in_txn() {
            let retries = self.autocommit_retry_limit();
            let mut again = 0u32;
            loop {
                let txn = self.open_txn();
                let (txn, done) = self.with_txn(txn, || self.follower_advance(s, applied_through));
                let done = match done {
                    Ok(a) => self.commit_owned(txn).map(|()| a),
                    Err(e) => {
                        self.rollback_owned(txn);
                        Err(e)
                    }
                };
                match done {
                    Err(GraphError::TxnConflict) if again < retries => again += 1,
                    done => return done,
                }
            }
        }
        let below = applied_through.saturating_add(1);
        let mark = self.follower_mark_recorded(s)?;
        let (was, first) = match &mark {
            Some(m) => (m.below, m.first),
            // Advanced before any apply: nothing under it was applied here, and nothing is counted as a gap.
            None => (below, below),
        };
        if mark.is_some() && below <= was {
            counted!("graph.follower an advance at or under its stream's mark changed nothing");
            return Ok(FollowerAdvance { below: was, moved: false, cleared: 0, unapplied: 0 });
        }
        let prefix = seq_prefix(&s.digest);
        ACTIVE_TXN.with(|t| {
            if let Some(txn) = t.borrow_mut().as_mut() {
                txn.note_read_range(&self.kv, &prefix);
            }
        });
        // The rows from the mark this advance found up to the one it writes go, and the window [max(was, first),
        // below) is what it vouches for. THE WALK IS BOUNDED TO THOSE ROWS. A row under the mark it found went with
        // the advance that wrote that mark, but a cleared row stays in the sealed segments as a deleted key until a
        // full compaction drops it (a young merge keeps it), so a walk of the stream's whole prefix met every row the
        // stream had ever cleared to find the few applied since its last advance: at 2,000,000 cleared rows over a
        // base and 64 young segments it read 17,702 blocks, about 1.3 s an advance, where the window reads 4 blocks
        // in about 0.05 ms (engram-bench's `advancecost`). From the found mark's seq the walk seeks each segment to
        // the block that holds it, and it ends at the new mark's. With no mark the stream has no rows, and nothing
        // bounds the walk from below.
        let window_from = was.max(first);
        let walk_from = if mark.is_some() { seq_key(&s.digest, was) } else { Vec::new() };
        let walk_to = seq_key(&s.digest, below);
        let mut rows: Vec<Vec<u8>> = Vec::new();
        self.store.for_each_key_range(&self.kv, &prefix, &walk_from, Some(walk_to.as_slice()), u64::MAX, &mut |body| {
            rows.push(body.to_vec());
            true
        });
        let (mut cleared, mut in_window) = (0u64, 0u64);
        for key in rows {
            let Some(seq) = seq_of(&key) else {
                continue;
            };
            if seq >= below {
                continue;
            }
            self.store_delete_w(&self.kv, &key);
            cleared += 1;
            if seq >= window_from {
                in_window += 1;
            }
        }
        let unapplied = below.saturating_sub(window_from).saturating_sub(in_window);
        self.follower_put_mark(s, below, first.min(below))?;
        counted!("graph.follower advances");
        if unapplied > 0 {
            counted!("graph.follower seqs advanced past with no row", unapplied);
            // Counted for the metric when the transaction commits, so a rollback or a refused commit counts nothing.
            TXN_TOUCHED.with(|t| {
                if let Some(touched) = t.borrow_mut().as_mut() {
                    touched.follower_unapplied += unapplied;
                }
            });
        }
        Ok(FollowerAdvance { below, moved: true, cleared, unapplied })
    }

    /// Every follower stream of this graph, where it stands: what a restarted follower and an operator read. The
    /// server shows a principal its own streams alone.
    pub fn follower_streams(&self) -> Result<Vec<FollowerStanding>, GraphError> {
        let mut out = Vec::new();
        for (key, value) in self.store.scan_body_prefix(&self.kv, MARK_TAG) {
            let m = Mark::decode(&value)?;
            let Some(digest) = key.get(key.len().saturating_sub(16)..).and_then(|d| <[u8; 16]>::try_from(d).ok())
            else {
                continue;
            };
            // The rows at or above the mark, counted as they pass and none held: a walk from the prefix's start
            // would meet every row the stream has cleared, which the segments keep as deleted keys.
            let (prefix, from) = (seq_prefix(&digest), seq_key(&digest, m.below));
            let pending = self.store.for_each_key_range(&self.kv, &prefix, &from, None, u64::MAX, &mut |_| true);
            out.push(FollowerStanding {
                issuer: m.issuer,
                subject: m.subject,
                stream: m.stream,
                below: m.below,
                first: m.first,
                pending,
            });
        }
        Ok(out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeMap;
    use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};

    use engram_key::{Namespace, Realm};
    use engram_store::Store;
    use engram_store::paged::BlockCache;

    fn graph() -> Graph {
        Graph::new(Store::new(), Realm(1), Namespace(1))
    }

    /// `f` in a transaction of its own, committed.
    fn in_txn<R>(g: &Graph, f: impl FnOnce() -> R) -> (R, Result<(), GraphError>) {
        let txn = g.open_txn();
        let (txn, r) = g.with_txn(txn, f);
        (r, g.commit_owned(txn))
    }

    /// Seq 1 applied and committed: the stream's mark row exists, `first` 1, so later replays write only their rows.
    fn first_apply(g: &Graph, s: &FollowerStream) {
        let ((), done) = in_txn(g, || g.follower_note_applied(s, 1).expect("record"));
        done.expect("commits");
    }

    #[test]
    fn a_mark_row_round_trips_and_a_short_one_is_corrupt() {
        let m = Mark { below: 7, first: 3, issuer: "https://idp".into(), subject: "svc".into(), stream: "t".into() };
        assert_eq!(Mark::decode(&m.encode()).expect("decodes"), m);
        assert!(matches!(Mark::decode(&m.encode()[..20]), Err(GraphError::Corrupt(_))));
    }

    #[test]
    fn a_stream_is_its_principals_own_and_named_streams_only() {
        let g = graph();
        let a = g.follower_stream("idp", "svc", "t").expect("a stream");
        assert_ne!(a.digest, g.follower_stream("idp", "other", "t").expect("b").digest, "another subject");
        assert_ne!(a.digest, g.follower_stream("idp2", "svc", "t").expect("c").digest, "another issuer, same sub");
        assert_ne!(
            g.follower_stream("ab", "c", "t").expect("d").digest,
            g.follower_stream("a", "bc", "t").expect("e").digest,
            "the names are framed"
        );
        assert!(g.follower_stream("idp", "svc", "").is_err());
        assert!(g.follower_stream("idp", "svc", &"x".repeat(MAX_STREAM_BYTES + 1)).is_err());
    }

    #[test]
    fn a_replay_outside_its_transaction_is_refused() {
        let g = graph();
        let s = g.follower_stream("idp", "svc", "t").expect("a stream");
        assert!(matches!(g.follower_seq_applied(&s, 1), Err(GraphError::Txn(_))));
        assert!(matches!(g.follower_note_applied(&s, 1), Err(GraphError::Txn(_))));
    }

    /// Applied once: a seq recorded in its replay's commit reads as applied after it, and a rolled-back replay
    /// recorded nothing.
    #[test]
    fn a_seq_is_applied_exactly_when_its_replay_commits() {
        let g = graph();
        let s = g.follower_stream("idp", "svc", "t").expect("a stream");
        let ((), done) = in_txn(&g, || {
            assert!(!g.follower_seq_applied(&s, 10).expect("check"));
            g.follower_note_applied(&s, 10).expect("record");
            assert!(g.follower_seq_applied(&s, 10).expect("its own write"), "read your writes");
        });
        done.expect("commits");
        let (applied, _) = in_txn(&g, || g.follower_seq_applied(&s, 10).expect("check"));
        assert!(applied, "committed, applied");
        let txn = g.open_txn();
        let (txn, ()) = g.with_txn(txn, || g.follower_note_applied(&s, 11).expect("record"));
        g.rollback_owned(txn);
        let (applied, _) = in_txn(&g, || g.follower_seq_applied(&s, 11).expect("check"));
        assert!(!applied, "rolled back, not applied");
        let other = g.follower_stream("idp", "svc", "u").expect("another stream");
        let (applied, _) = in_txn(&g, || g.follower_seq_applied(&other, 10).expect("check"));
        assert!(!applied, "another stream's seq 10 is its own");
    }

    /// THE MISS IS IN THE READ SET (security's review, change c): two replays of one seq both find it absent and
    /// both record it; the second commit aborts, and its retry finds the seq applied.
    #[test]
    fn two_replays_of_one_seq_commit_once_and_the_second_is_told_it_is_applied() {
        let g = graph();
        let s = g.follower_stream("idp", "svc", "t").expect("a stream");
        // The stream's mark row written first, so neither replay below writes it: the seq row is all they share.
        first_apply(&g, &s);
        let (t1, t2) = (g.open_txn(), g.open_txn());
        let (t1, a) = g.with_txn(t1, || g.follower_seq_applied(&s, 5).expect("check"));
        let (t2, b) = g.with_txn(t2, || g.follower_seq_applied(&s, 5).expect("check"));
        assert!(!a && !b, "both find seq 5 absent");
        let (t1, ()) = g.with_txn(t1, || g.follower_note_applied(&s, 5).expect("record"));
        let (t2, ()) = g.with_txn(t2, || g.follower_note_applied(&s, 5).expect("record"));
        g.commit_owned(t1).expect("the first commits");
        assert!(matches!(g.commit_owned(t2), Err(GraphError::TxnConflict)), "the second aborts at validation");
        let (applied, _) = in_txn(&g, || g.follower_seq_applied(&s, 5).expect("check"));
        assert!(applied, "its retry is told seq 5 is applied");
    }

    /// The same through the direct path's own transaction (`own_txn_if_direct`'s shape, commit_owned), with a
    /// concurrent replay committing between the check and the commit.
    #[test]
    fn a_replay_whose_seq_another_committed_meanwhile_aborts_through_the_owned_path() {
        let g = graph();
        let s = g.follower_stream("idp", "svc", "t").expect("a stream");
        first_apply(&g, &s);
        let txn = g.open_txn();
        let (txn, applied) = g.with_txn(txn, || g.follower_seq_applied(&s, 9).expect("check"));
        assert!(!applied);
        let ((), other) = in_txn(&g, || g.follower_note_applied(&s, 9).expect("the other copy"));
        other.expect("the other copy commits first");
        let (txn, ()) = g.with_txn(txn, || g.follower_note_applied(&s, 9).expect("record"));
        assert!(matches!(g.commit_owned(txn), Err(GraphError::TxnConflict)));
    }

    #[test]
    fn an_advance_raises_the_mark_clears_its_rows_and_counts_what_it_passed_unapplied() {
        let g = graph();
        let s = g.follower_stream("idp", "svc", "t").expect("a stream");
        for seq in [100, 101, 103, 107] {
            let ((), done) = in_txn(&g, || g.follower_note_applied(&s, seq).expect("record"));
            done.expect("commits");
        }
        let a = g.follower_advance(&s, 104).expect("advance");
        assert_eq!(a, FollowerAdvance { below: 105, moved: true, cleared: 3, unapplied: 2 }, "102 and 104 had no row");
        let st = g.follower_streams().expect("streams");
        assert_eq!(st.len(), 1);
        assert_eq!((st[0].below, st[0].first, st[0].pending), (105, 100, 1), "107 still a row");
        assert_eq!((st[0].issuer.as_str(), st[0].subject.as_str(), st[0].stream.as_str()), ("idp", "svc", "t"));
        let (under, _) = in_txn(&g, || g.follower_seq_applied(&s, 102).expect("check"));
        assert!(under, "under the mark is applied, its row or not");
        let back = g.follower_advance(&s, 50).expect("an advance backwards");
        assert_eq!(back, FollowerAdvance { below: 105, moved: false, cleared: 0, unapplied: 0 }, "monotonic");
        let same = g.follower_advance(&s, 104).expect("the same place again");
        assert!(!same.moved);
        let on = g.follower_advance(&s, 107).expect("advance");
        assert_eq!(on, FollowerAdvance { below: 108, moved: true, cleared: 1, unapplied: 2 }, "105 and 106 unapplied");
        assert_eq!(g.follower_streams().expect("streams")[0].pending, 0);
    }

    /// An advance before any apply names the place it starts from and counts no gap under it.
    #[test]
    fn a_first_advance_counts_no_gap_below_where_the_stream_began() {
        let g = graph();
        let s = g.follower_stream("idp", "svc", "t").expect("a stream");
        let ((), done) = in_txn(&g, || g.follower_note_applied(&s, 1_000_000).expect("record"));
        done.expect("commits");
        let a = g.follower_advance(&s, 1_000_000).expect("advance");
        assert_eq!(a, FollowerAdvance { below: 1_000_001, moved: true, cleared: 1, unapplied: 0 });
        let fresh = g.follower_stream("idp", "svc", "fresh").expect("a stream never applied");
        let a = g.follower_advance(&fresh, 41).expect("advance");
        assert_eq!(a, FollowerAdvance { below: 42, moved: true, cleared: 0, unapplied: 0 });
    }

    /// Every seq row of `s` the store holds committed, by seq.
    fn rows(g: &Graph, s: &FollowerStream) -> Vec<u64> {
        g.store.scan_bodies_prefix(&g.kv, &seq_prefix(&s.digest)).iter().filter_map(|k| seq_of(k)).collect()
    }

    /// `seqs` applied, a thousand to a transaction: the rows are what these tests count, not the commits.
    fn apply(g: &Graph, s: &FollowerStream, seqs: std::ops::Range<u64>) {
        let all: Vec<u64> = seqs.collect();
        for chunk in all.chunks(1_000) {
            let ((), done) = in_txn(g, || {
                for &seq in chunk {
                    g.follower_note_applied(s, seq).expect("record");
                }
            });
            done.expect("commits");
        }
    }

    /// A directory of its own under the temp dir, removed on drop.
    struct Scratch(std::path::PathBuf);

    impl Scratch {
        fn new(tag: &str) -> Scratch {
            static N: AtomicU64 = AtomicU64::new(0);
            let p = std::env::temp_dir().join(format!(
                "engram-follower-{tag}-{}-{}",
                std::process::id(),
                N.fetch_add(1, Ordering::Relaxed)
            ));
            let _ = std::fs::remove_dir_all(&p);
            std::fs::create_dir_all(&p).expect("a scratch directory");
            Scratch(p)
        }
    }

    impl Drop for Scratch {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    /// Every read of a block of a paged segment, from the cache or the file.
    const BLOCKS_READ: [&str; 4] =
        ["paged.block cache hit", "paged.block cache miss", "paged.block cache scan hit", "paged.block cache scan miss"];

    /// A paged store over a base, a full compaction's output of two nodes; seqs 1 to `cleared` applied in four
    /// rounds, each round's rows paged out and then advanced past, the advance's deletes paged out after it, as a
    /// follower's rows are sealed before its advance clears them; the first two rounds' four segments merged young
    /// into one, which keeps deleted keys as a full compaction would not; then 13 seqs above the mark, ten paged out
    /// and three in the write tail. The blocks the next advance reads, and what it did.
    fn an_advance_after(cleared: u64) -> (u64, FollowerAdvance) {
        let dir = Scratch::new("walk");
        let (store, cache): (Store, std::sync::Arc<BlockCache>) =
            Store::open_paged_dir(&dir.0, 64 << 20).expect("a paged store");
        let g = Graph::new(store.clone(), Realm(1), Namespace(1));
        let s = g.follower_stream("idp", "svc", "t").expect("a stream");
        // Two segments: a compaction of one is skipped as done, and writes no base.
        for label in ["Base", "Base2"] {
            g.create_node(&[label.into()], &BTreeMap::new()).expect("a node");
            store.seal();
            store.spill_sealed_into(&dir.0, &cache).expect("spill");
        }
        store.compact_paged_to_dir(&dir.0, &cache).expect("the base");
        let per = cleared / 4;
        let mut next = 1u64;
        for round in 0..4 {
            apply(&g, &s, next..next + per);
            next += per;
            store.seal();
            store.spill_sealed_into(&dir.0, &cache).expect("spill");
            g.follower_advance(&s, next - 1).expect("advance");
            store.seal();
            store.spill_sealed_into(&dir.0, &cache).expect("spill");
            if round == 1 {
                store.compact_paged_young(&dir.0, &cache).expect("the young merge").expect("merged");
            }
        }
        apply(&g, &s, next..next + 10);
        store.seal();
        store.spill_sealed_into(&dir.0, &cache).expect("spill");
        apply(&g, &s, next + 10..next + 13);
        let (a, c) = engram_observe::with_counters(|| g.follower_advance(&s, next + 12).expect("advance"));
        (BLOCKS_READ.iter().map(|k| c.get(*k).copied().unwrap_or(0)).sum(), a)
    }

    /// THE WALK IS THE WINDOW (ledger L-2453): an advance reads the blocks its window's rows lie in, however many
    /// rows its stream cleared before, which the sealed segments keep as deleted keys until a full compaction. It
    /// walked the stream's whole prefix, every one of them from every segment, to find the rows applied since its
    /// last advance. Seven paged segments (the base, the young merge of the first two rounds, the last two rounds'
    /// four, the live rows') and a tail in each arm; forty times the cleared rows may cost the walk no more than a
    /// block a segment.
    #[test]
    fn an_advance_reads_the_blocks_of_its_window_however_many_rows_its_stream_cleared_before() {
        let (few, a) = an_advance_after(1_000);
        let (many, b) = an_advance_after(40_000);
        println!("blocks an advance read: {few} after 1,000 rows were cleared, {many} after 40,000");
        for (arm, x) in [("1,000", a), ("40,000", b)] {
            assert_eq!((x.moved, x.cleared, x.unapplied), (true, 13, 0), "after {arm}: the 13 live rows, none missing");
        }
        assert!(few > 0, "the advance read no block: its walk is not over the paged segments");
        assert!(
            many <= few + 7,
            "an advance read {many} blocks after 40,000 rows were cleared and {few} after 1,000: it walks the rows \
             earlier advances cleared"
        );
    }

    /// THE ONE ROW AN ADVANCE CAN LEAVE UNDER ITS MARK (ledger L-2453). A replay of seq 7 checks it and records it;
    /// before it commits, the follower advances past 7, which has no row yet, as when a consumer was handed over
    /// with the old one still applying. Neither commit reads what the other writes, so both commit, the advance
    /// first. Row 7 stands under the mark: seq 7 reads applied, as a second copy is told at its check; pending
    /// leaves it out; and the advances after it, which walk from their own marks, never meet it. The advance
    /// counted 7 among the seqs it passed with no row, which bounds how many such rows there are. A node writer
    /// commits throughout, and the replay's commit lands once in the write tail and once after a seal.
    #[test]
    fn a_replay_committed_after_an_advance_passed_its_seq_leaves_one_inert_row_the_count_bounds() {
        for seal in [false, true] {
            let g = graph();
            let s = g.follower_stream("idp", "svc", "t").expect("a stream");
            first_apply(&g, &s);
            let a = g.follower_advance(&s, 5).expect("the first advance");
            assert_eq!(a, FollowerAdvance { below: 6, moved: true, cleared: 1, unapplied: 4 });
            let (stop, nodes) = (AtomicBool::new(false), AtomicU64::new(0));
            std::thread::scope(|sc| {
                sc.spawn(|| {
                    while !stop.load(Ordering::Acquire) {
                        g.create_node(&["Other".into()], &BTreeMap::new()).expect("a node");
                        nodes.fetch_add(1, Ordering::Release);
                    }
                });
                while nodes.load(Ordering::Acquire) == 0 {
                    std::hint::spin_loop();
                }
                let txn = g.open_txn();
                let (txn, applied) = g.with_txn(txn, || g.follower_seq_applied(&s, 7).expect("check"));
                assert!(!applied, "seq 7 is not applied when its replay begins");
                let (txn, ()) = g.with_txn(txn, || g.follower_note_applied(&s, 7).expect("record"));
                let counted = crate::counters::FOLLOWER_SEQS_ADVANCED_PAST_UNAPPLIED.load(Ordering::Relaxed);
                let passed = g.follower_advance(&s, 9).expect("the advance past 7");
                assert!(
                    crate::counters::FOLLOWER_SEQS_ADVANCED_PAST_UNAPPLIED.load(Ordering::Relaxed) >= counted + 4,
                    "the advance's commit did not count the four seqs it passed with no row, 7 among them"
                );
                assert_eq!(passed, FollowerAdvance { below: 10, moved: true, cleared: 0, unapplied: 4 }, "6 to 9 no row");
                if seal {
                    g.store.seal();
                }
                g.commit_owned(txn).expect("the replay commits after the advance: neither read what the other wrote");
                stop.store(true, Ordering::Release);
            });
            assert!(nodes.load(Ordering::Acquire) > 0, "the writer committed nothing");
            assert_eq!(rows(&g, &s), vec![7], "row 7 stands, under the mark (sealed: {seal})");
            let (again, _) = in_txn(&g, || g.follower_seq_applied(&s, 7).expect("a second copy's check"));
            assert!(again, "a second copy of seq 7 is told it is applied, and runs nothing");
            let st = g.follower_streams().expect("streams");
            assert_eq!((st[0].below, st[0].pending), (10, 0), "pending counts the rows at or above the mark alone");
            apply(&g, &s, 10..13);
            let on = g.follower_advance(&s, 12).expect("the next advance");
            assert_eq!(on, FollowerAdvance { below: 13, moved: true, cleared: 3, unapplied: 0 }, "its window alone");
            assert_eq!(rows(&g, &s), vec![7], "the next advance walked from its own mark and never met row 7");
            let (still, _) = in_txn(&g, || g.follower_seq_applied(&s, 7).expect("check"));
            assert!(still, "and seq 7 still reads applied");
        }
    }

    /// AN ADVANCE CLEARS ITS WHOLE WINDOW under replays committing above its mark throughout (ledger L-2453). A
    /// replayer applies seqs 1 to 4,000 in order, each in its own transaction, at most 64 past the mark, so the two
    /// interleave; a follower advances to the last seq the replayer has committed, as a follower does once it has
    /// committed its place, sealing every sixty-fourth advance that moved; a node writer commits throughout. After
    /// every advance no row stands under its mark and it passed no seq without a row; an advance a replay's commit
    /// refused is run again. At the end every row is cleared, and pending is the rows at or above the mark.
    #[test]
    fn under_replays_committing_above_its_mark_an_advance_leaves_no_row_under_it() {
        const LAST: u64 = 4_000;
        let g = graph();
        let s = g.follower_stream("idp", "svc", "t").expect("a stream");
        let (committed, done, stop) = (AtomicU64::new(0), AtomicBool::new(false), AtomicBool::new(false));
        let advanced = AtomicU64::new(0);
        let mut advances = 0u64;
        let mut refused = 0u64;
        std::thread::scope(|sc| {
            sc.spawn(|| {
                while !stop.load(Ordering::Acquire) {
                    g.create_node(&["Other".into()], &BTreeMap::new()).expect("a node");
                }
            });
            sc.spawn(|| {
                for seq in 1..=LAST {
                    while seq > advanced.load(Ordering::Acquire) + 64 {
                        std::thread::yield_now();
                    }
                    loop {
                        let txn = g.open_txn();
                        let (txn, applied) = g.with_txn(txn, || g.follower_seq_applied(&s, seq).expect("check"));
                        assert!(!applied, "seq {seq} read applied before its replay committed");
                        let (txn, ()) = g.with_txn(txn, || g.follower_note_applied(&s, seq).expect("record"));
                        match g.commit_owned(txn) {
                            Ok(()) => break,
                            Err(GraphError::TxnConflict) => continue,
                            Err(e) => panic!("seq {seq}: {e:?}"),
                        }
                    }
                    committed.store(seq, Ordering::Release);
                }
                done.store(true, Ordering::Release);
            });
            loop {
                let finished = done.load(Ordering::Acquire);
                let through = committed.load(Ordering::Acquire);
                if through > 0 {
                    match g.follower_advance(&s, through) {
                        Ok(a) => {
                            let under: Vec<u64> = rows(&g, &s).into_iter().filter(|&q| q < a.below).collect();
                            assert!(under.is_empty(), "rows under the mark {} after an advance: {under:?}", a.below);
                            assert_eq!(a.unapplied, 0, "an advance to {through} passed a seq with no row");
                            advanced.store(a.below - 1, Ordering::Release);
                            if a.moved {
                                advances += 1;
                                if advances.is_multiple_of(64) {
                                    g.store.seal();
                                }
                            }
                        }
                        Err(GraphError::TxnConflict) => refused += 1,
                        Err(e) => panic!("an advance to {through}: {e:?}"),
                    }
                }
                if finished {
                    break;
                }
            }
            stop.store(true, Ordering::Release);
        });
        println!("{advances} advances moved, {refused} refused by a replay's commit and run again");
        assert!(advances >= LAST / 64, "{advances} advances moved: the replays and the advances did not interleave");
        let st = g.follower_streams().expect("streams");
        assert_eq!(st[0].below, LAST + 1, "the last advance reached the last seq");
        let left = rows(&g, &s);
        assert!(left.is_empty(), "rows left: {left:?}");
        assert_eq!(st[0].pending, 0, "pending is the rows at or above the mark");
    }
}
