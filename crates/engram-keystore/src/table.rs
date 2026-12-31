//! A key table in one file: for keys that must live beside what they protect
//! rather than in the data store — the audit key, whose chain is deliberately
//! separate from the data WAL.
//!
//! The file holds wrapped rows and tombstones only: useless without the
//! custodian that wrapped them. A change is durable before the call returns:
//! the [`KeyTable`] contract, which is what makes a nonce-stream fence a
//! fence.
//!
//! # A change writes what it changes (L-1777)
//!
//! The file is the table as of its last rewrite, followed by the changes
//! made since, each appended as a frame checked by its digest and synced
//! before the call returns: a nonce-stream reservation's fences, a key's
//! making — with, for a column generation a statement makes, the record of
//! the data directory it was made for (L-1795) — and that record's end.
//! Everything else — a key's rewrapping, a shred, a destruction, a restore
//! found or settled, a key moved, a directory recorded — rewrites the table
//! whole through a synced temporary and a rename, and syncs the directory
//! after the rename (on Windows, where a directory cannot be synced, the
//! rename is written through instead), as does a change once the frames
//! appended since the last rewrite are as long as the table they follow. A
//! rewrap is never appended: the frame would supersede the old row only for
//! a reader that applies it, and the table as written whole would hold the
//! row under the root or custodian it moved off — a root rotation's whole
//! purpose is that a root that leaked opens no row of the live file. A
//! frame a crash cut short is no frame: the file is read up to the last whole
//! one, and the next change, or the next open, which rewrites a table that
//! holds frames whole, cuts it off. So at thousands of tenants a reservation
//! writes a few hundred bytes, not every tenant's rows — at 10,000 tenants,
//! beside a table of about 3 MB, 207 bytes with its ledger's frame and the
//! witness, and a key's making 294 — and the rewrites it costs are spread
//! over as many changes as the table is long. The ledger below is
//! kept the same way, each change's generation appended to it. Every witness
//! is still written whole at every change, MACed as one record — which a
//! writer to its directory cannot cut back as it could a file appended to —
//! and is a few bytes: each realm's newest column generation is kept in a
//! file beside it, named by its digest, written only when a column key was
//! made; and the anchor's record carries the generation alone unless one was.
//!
//! A file is appended to only once a directory sync has made its rename
//! durable (L-1956): a power loss that undoes the rename takes every change
//! appended since with it. So after a rewrite whose directory sync failed
//! the next change is written whole too, and an open syncs the directory
//! before anything is appended, as the process that wrote the files may have
//! stopped before its own sync.
//!
//! # One process at a time (remediation plan M19, decision D13)
//!
//! A table is open in one process: [`FileKeyTable::open`] takes an exclusive
//! lock on `<table>.lock` and holds it for as long as the table is open, and
//! a second opener — another server, a library database, a tool — is refused
//! by name. Two holders would each keep their own copy of the fences, hand
//! out the same nonce streams, and seal two values under one key and one
//! nonce. The lock is the operating system's, so a process that dies gives it
//! back with nothing left to clean up. Inside the process, the table's mutex
//! orders every change, and [`KeyTable::put_new`] re-reads under it: of two
//! first writes to a realm, the second takes the key the first one made.
//!
//! # A restore is caught
//!
//! The table carries a generation, one more at every rewrite. Beside it, a
//! ledger (`<table>.ledger`) records the highest generation the table has
//! been written at and every key it has destroyed; it is written after the
//! table, so it is never ahead of a table that was not put back. A table
//! whose generation is below its ledger's was restored from an older copy:
//! its fences are rewound, so streams past them may already have sealed
//! values, and it may hold keys shredded since. So [`FileKeyTable::open`]
//!
//! - re-applies every tombstone the ledger holds, before anything reads, so
//!   an older table cannot bring a shredded realm back;
//! - closes the fence of every key a restored table holds, so nothing more
//!   is sealed under any of them, and reports the table
//!   [restored](KeyTable::restored) — durably, in the table, so a crash
//!   before it is dealt with finds it again — until the key ring has rotated
//!   every live realm to a fresh generation
//!   ([`engram_crypto::KeyRing::settle_restore`]). A column's key stays
//!   closed until it is rotated (`ROTATE COLUMN KEY`).
//!
//! A table with no ledger beside it, written by this build, is treated the
//! same way: nothing shows it is the latest. One written by a build before
//! the ledger existed is adopted as it is, once.
//!
//! What the ledger cannot catch is a restore that puts an older ledger back
//! with its table — a copy of the whole directory. A backup is the keystore
//! and its table (what `--verify-keystore-backup` reads); the ledger is this
//! table's own record of how far it has got, and is restored with neither.
//! So a table that serves a data directory keeps a WITNESS there too
//! ([`FileKeyTable::witness`]; the R4 review's F157.b): a file recording the
//! table's generation, written after the table at every change and MACed
//! under a key the directory's writer does not hold. A copy of the keys
//! directory does not reach it, and a table and ledger below it are treated
//! as a table below its ledger is. The table records, in itself and in its
//! ledger, each witness it has written, so a witness it records and does not
//! find — removed along with the copy put back — is taken for one it was
//! found below too; a copy taken before the table first wrote that witness
//! does not record it.
//!
//! A host that rolls back its whole disk puts the witness back with the
//! table and its ledger. With `custodian = "bao"`, the table's generation is
//! recorded outside the host too ([`FileKeyTable::anchor`], remediation plan
//! L-1225): an ANCHOR, written with check-and-set after the table, its ledger
//! and its witnesses at every change. A table found below its anchor, or
//! recording an anchor it does not find — at the place it anchored, or at
//! none, the configuration naming a place it never wrote — is treated as
//! restored. Each witness and the anchor also record every realm's newest
//! column generation, so a table found below either tells a column
//! generation the restore lost from one never made (L-1566, L-1677). A
//! check-and-set refused, or whose answer was lost, is settled by reading the
//! anchor again: a record this process wrote is its own write, made; any
//! other refuses the change.
//!
//! A data directory restored from a backup comes with keys that may be older
//! than the last ones its writer used, and a restored directory is new to
//! the table, so no witness of its own shows it. So `engram-server restore`
//! marks the directory it writes, and the first start over it takes the
//! table as restored whatever the table shows
//! ([`FileKeyTable::treat_as_restored`], L-2613) — unless an anchor in
//! OpenBao has just shown the table current. And where nothing catches a
//! table that went back, every sealer's counter starts where the operating
//! system says, so a stream handed out again repeats no nonce (the
//! `engram_crypto` documentation, "A counter starts where the operating
//! system says").
//!
//! # Destruction is recorded before it happens (remediation plan NEW-8)
//!
//! A realm's shred and a column key's drop are recorded in the table — and in
//! the ledger beside it, so an older table put back does not lose them —
//! before any key is destroyed: the realm's record names the custodians that
//! wrapped its keys. From the record on, the table refuses a live row for any
//! key it dooms, under its own lock, so no key is made for a realm whose
//! shred has begun, and a tombstone is never replaced by a live row.
//!
//! # An encrypted data directory is recorded (remediation plan L6)
//!
//! A data directory encrypted at rest carries a marker that says so, and
//! anyone who can write the directory can delete it. So the table records
//! the directory too, by its canonical path, in the table and in the ledger:
//! a boot that finds the marker gone from a directory the table records
//! refuses it by name ([`recorded_sealed_directories`] reads the record
//! without the lock, for a boot that serves the directory with encryption
//! off), and an older table put back does not lose the record.
//!
//! A directory's opt-in is recorded too, in the table alone, from the moment
//! its store begins to adopt what it holds until the directory is recorded
//! encrypted ([`recorded_opt_ins`]): a boot after a crash between the two
//! finds a directory whose files show what a store sealed at rest writes and
//! no marker, and opts it in again where its opt-in is recorded, rather than
//! refuse it as one whose marker was deleted.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Condvar, Mutex, RwLock};

use engram_crypto::{KeyEpoch, KeyError, KeyId, KeyRow, KeyTable, ShredRecord, live_row_refused, merge_shred};
use engram_key::{Namespace, Realm};
use engram_observe::{counted, crash_point};

const MAGIC: &[u8; 8] = b"ENGRAMKT";
/// The table's format: 2 adds the generation and the closed fences, 3 the
/// recorded shreds and doomed keys, 4 a namespace in every key id, for the
/// namespaces' own keys (remediation plan NEW-3), 5 the data directories
/// encrypted at rest (L6), 6 the data directories whose opt-in has begun, 7
/// the witnesses it has written, 8 the anchors it has written and the column
/// generations a restore lost (L-1225, L-1406). A table of format 1 (no
/// generation) still opens, at generation 0, one of format 2 with nothing
/// recorded, one of formats 1 to 3 with every key its realm's own, one of
/// formats 1 to 4 with no directory recorded, one of formats 1 to 5 with no
/// opt-in recorded, one of formats 1 to 6 with no witness recorded, and one
/// of formats 1 to 7 with no anchor and no lost generation recorded. Format 9
/// is format 8 followed by the changes appended since it was written
/// ([`Change`]; L-1777), and 10 adds the column generations made for a data
/// directory whose catalogue does not name them yet (L-1795): a table of
/// format 9 opens with none recorded, and only a table of this format is
/// appended to.
const VERSION: u8 = 10;
const LEDGER_MAGIC: &[u8; 8] = b"ENGRAMKL";
/// The ledger's format: 2 adds the recorded shreds and doomed keys, 3 a
/// namespace in every key id, 4 the data directories encrypted at rest, 5 the
/// witnesses the table has written, 6 the anchors it has written and each
/// realm's newest column generation (L-1225, L-1406), 7 the generations of the
/// table's appended changes, appended after it, each with the realms' newest
/// column generations it moved (L-1777). A ledger of format 1 still opens,
/// with nothing recorded, one of formats 1 and 2 with every key its realm's
/// own, one of formats 1 to 3 with no directory recorded, one of formats 1 to
/// 4 with no witness recorded, and one of formats 1 to 5 with no anchor and no
/// column generation recorded.
const LEDGER_VERSION: u8 = 7;
/// What the digest of a table's appended change covers before its bytes.
const CHANGE_DOMAIN: &[u8] = b"engram-keytable-change-v1";
/// What the digest of a ledger's appended generation covers before its bytes.
const LEDGER_CHANGE_DOMAIN: &[u8] = b"engram-keytable-ledger-change-v1";
/// The bytes of frames a file may hold past what it was last written whole
/// at, below which a change is appended whatever the file's own length: a
/// small table is rewritten no more often than every few hundred changes.
const MIN_APPENDED: u64 = 64 * 1024;

#[derive(Default, Clone)]
struct State {
    rows: BTreeMap<KeyId, KeyRow>,
    fences: BTreeMap<KeyId, u32>,
    /// Keys whose fence was closed when the table was found restored: their
    /// streams past the fence may have been used, so none is handed out.
    closed: BTreeSet<KeyId>,
    /// One more at every rewrite of the file.
    generation: u64,
    /// Set when the table was found restored, to the generation its ledger
    /// had recorded, and cleared once every live realm has been rotated: a
    /// crash before that finds the restore again at the next open.
    pending: Option<u64>,
    /// Every realm whose shred has begun, finished or not.
    shreds: BTreeMap<Realm, ShredRecord>,
    /// Every key whose destruction is recorded and not yet a tombstone, and
    /// when it was recorded.
    doomed: BTreeMap<KeyId, u64>,
    /// Every data directory encrypted at rest, by its canonical path.
    sealed_dirs: BTreeSet<String>,
    /// Every data directory whose opt-in to encryption at rest has begun and
    /// is not yet in `sealed_dirs`, by its canonical path. Not in the
    /// ledger: a table put back from before one has lost it, and the
    /// directory is refused rather than opted in again.
    opt_ins: BTreeSet<String>,
    /// Every witness the table has written ([`FileKeyTable::witness`]), by
    /// its canonical path: one of them missing is no new witness.
    witnessed: BTreeSet<String>,
    /// Every anchor the table has written ([`FileKeyTable::anchor`]), by
    /// where it is: one of them found empty is no new anchor.
    anchored: BTreeSet<String>,
    /// The column generations of each realm a restore lost — made after the
    /// copy the table was put back from — as `(above, up to)` ranges: a
    /// generation in one that the table holds no row of was made and lost,
    /// not never made (remediation plan L-1406).
    lost: BTreeMap<Realm, Vec<(u32, u32)>>,
    /// Whether a restore lost what cannot be told: the table was put back
    /// with its ledger, found by a witness or an anchor record an earlier
    /// build wrote, which record no column generation, or by one removed;
    /// beside a ledger from before it kept column generations; or by a build
    /// from before the table recorded what a restore lost. Every column
    /// generation the table holds no row of may then have been made and
    /// lost.
    lost_untold: bool,
    /// Each column generation a statement made for a data directory, by its
    /// canonical path, whose catalogue commit naming it has not been seen to
    /// land ([`KeyTable::put_new_made_for`]; L-1795): what that directory's
    /// next start destroys where its catalogue does not name it. Ended by the
    /// commit's landing, by a tombstone, and by a restore found — the
    /// catalogue a start then reads may be as old as the copy. Not in the
    /// ledger: a table put back from before one lost the generation's row
    /// with it.
    made_for: BTreeMap<KeyId, String>,
}

/// What the ledger beside the table records.
#[derive(Default, Clone, PartialEq, Eq)]
struct Ledger {
    /// The highest generation the table has been written at.
    generation: u64,
    /// Every key the table has destroyed, and when.
    destroyed: BTreeMap<KeyId, u64>,
    /// Every realm whose shred has begun: when, and the custodians its record
    /// names. A table put back from before the shred gets it back.
    shreds: BTreeMap<Realm, (u64, Vec<String>)>,
    /// Every key whose destruction was recorded and is not yet in
    /// `destroyed`.
    doomed: BTreeMap<KeyId, u64>,
    /// Every data directory the table has recorded encrypted at rest: a
    /// table put back from before one was gets it back.
    sealed_dirs: BTreeSet<String>,
    /// Every witness the table has written: a table put back alone, from
    /// before it wrote one, gets it back.
    witnessed: BTreeSet<String>,
    /// Every anchor the table has written: a table put back alone, from
    /// before it wrote one, gets it back.
    anchored: BTreeSet<String>,
    /// Each realm's newest column generation the table has held a row of:
    /// what a table put back alone lost of it is told from what it holds
    /// (remediation plan L-1406).
    columns_made: BTreeMap<Realm, u32>,
    /// Whether `columns_made` was kept: a ledger of format 6 or later, or
    /// one this build has written. An older one never recorded a column
    /// generation, so what a table put back beside it lost cannot be told
    /// from it.
    columns_told: bool,
}

/// The MAC a key table's witness is written and checked with
/// ([`FileKeyTable::witness`]): keyed by a key its directory's writer does
/// not hold — the server's is under the store's integrity key.
pub type WitnessMac = std::sync::Arc<dyn Fn(&[u8]) -> [u8; 32] + Send + Sync>;

/// What a key table's witness said when the table was first held to it
/// ([`FileKeyTable::witness`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Witnessed {
    /// There was none: one is written now.
    New,
    /// The table was found at or past the generation it records, and the
    /// witness was written for this data directory — or by a build from
    /// before a witness named it — and, when it is behind the table, no
    /// record of a column generation made for this directory was let go of
    /// ([`Witnessed::Behind`]).
    Current,
    /// The table was found at or past the generation it records, and the
    /// witness was written for another data directory, which is no longer in
    /// its place: this one is that directory moved here, or a copy of it
    /// (L-1854). The records of column generations made for this path and
    /// not yet named by its catalogue ([`KeyTable::put_new_made_for`]) are
    /// let go of, their generations left live: they were made by the
    /// directory that was here, which this one is not. Those made for the
    /// other directory are recorded for this one when the witness is the one
    /// the table wrote at its latest generation — this directory is the one
    /// the table last served, as it left it, moved here — and left to the
    /// other's otherwise: a copy taken before the table's last change may be
    /// older than the commits they wait on.
    Moved {
        /// The data directory the witness was written for, by its canonical
        /// path, where the table records witnessing it.
        from: Option<String>,
        /// The records of the other directory now this one's.
        rehomed: usize,
        /// The records of this path let go of.
        left_live: usize,
    },
    /// The table was found at or past the generation it records, and the
    /// witness was written for another data directory that is still in its
    /// place, holding a witness written for itself — or one that cannot show
    /// it gone: naming no directory, not verifying, unreadable, or at a
    /// place the table records no witness at — so this one is taken for a
    /// copy of it (L-1854). A move leaves nothing behind; a copy leaves the
    /// original, and the copy carries the witness the original holds, at the
    /// table's latest generation when nothing wrote the table since. A copy taken
    /// between a statement's key and its catalogue commit holds the
    /// catalogue from before that commit, so the original's records are not
    /// handed to it: handed to the copy, its start would destroy a generation
    /// the original names. They are left at the original's place, and the
    /// original's next start lets go of them too, their generations left
    /// live: this witness writes the table, so the original's witness is
    /// then behind it ([`Witnessed::Behind`], ledger L-2038). The records
    /// made for this path are let go of, their generations left live, as a
    /// move's are.
    Copied {
        /// The data directory the witness was written for, by its canonical
        /// path, where the table records witnessing it.
        from: Option<String>,
        /// The records of this path let go of.
        left_live: usize,
    },
    /// The table was found past the generation the witness records, which
    /// was written for this data directory, and the table held records of
    /// column generations made for it that its catalogue did not yet name:
    /// let go of, their generations left live (L-1854). The table was written
    /// since this directory's witness last was — by another directory's
    /// server or a command, or this directory is an older copy of the one
    /// the table last wrote it in — so its catalogue may be older than the
    /// commits those records wait on, and its start would destroy a
    /// generation the newer one names.
    Behind {
        /// The generation the table was found at.
        table: u64,
        /// The generation the witness records.
        witness: u64,
        /// The records let go of.
        left_live: usize,
    },
    /// The table was found below it: put back from an older copy, its ledger with
    /// it. It is treated as restored ([`KeyTable::restored`]).
    Restored {
        /// The generation the table was found at.
        table: u64,
        /// The generation the witness records.
        witness: u64,
    },
    /// There was none, and the table records writing one there: it was
    /// removed — perhaps with the keys directory put back from an older copy,
    /// which whoever can write both would remove it to hide. Whether it was
    /// cannot be told, so the table is treated as restored
    /// ([`KeyTable::restored`]), and the witness is written afresh.
    Removed {
        /// The generation the table was found at.
        table: u64,
    },
}

/// Where a key table's generation is recorded outside the host the table is
/// served on (remediation plan L-1225): with `custodian = "bao"`, a secret in
/// OpenBao, written with check-and-set. A host that can roll back the whole
/// disk — the keys directory, its ledger and every witness with it — cannot
/// roll this back, so a table behind it is caught as one put back from an
/// older copy.
pub trait GenerationAnchor: Send + Sync {
    /// Where the record is, in words, for the operator: the secret's path.
    fn place(&self) -> String;
    /// What is recorded there now ([`AnchorRecord`]). Anything that cannot
    /// answer is [`KeyError::Unavailable`].
    fn read(&self) -> Result<AnchorRecord, KeyError>;
    /// Record `generation`, and each realm's newest column generation the
    /// table has held a row of, `columns_made` (L-1677), only if the record
    /// is still at `version` — `0` for one never written — and return the
    /// record's new version. `columns_made` is `None` when no column
    /// generation was made since the last write that sent them (L-1777): the
    /// record keeps the ones it holds, and the write carries the generation
    /// alone, a change at thousands of tenants sending no realm's. The write
    /// carries this anchor's own mark, so a read of the record says whether
    /// this anchor wrote it ([`AnchorRecord::ours`]). A record another writer
    /// moved since is refused by name ([`KeyError::Unavailable`], naming the
    /// check-and-set): another server holds a table anchored at the same
    /// place, or this one was put back. A write whose answer did not arrive
    /// is [`KeyError::Unavailable`] too, and may have been made.
    fn write(&self, generation: u64, columns_made: Option<&BTreeMap<Realm, u32>>, version: u64) -> Result<u64, KeyError>;
}

/// What a [`GenerationAnchor`] holds when it is read.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AnchorRecord {
    /// The generation recorded; `None` when nothing is there to read — never
    /// written, or deleted.
    pub generation: Option<u64>,
    /// Each realm's newest column generation recorded with it (L-1677):
    /// what tells a column generation a whole disk rolled back lost from one
    /// never made. `None` for a record that holds the generation alone, as
    /// a build before it wrote, which tells nothing of them.
    pub columns_made: Option<BTreeMap<Realm, u32>>,
    /// The version a check-and-set write names next: `0` for a record never
    /// written. A record deleted keeps counting its versions — OpenBao's KV
    /// version 2 keeps them past a delete — so a write after a delete names
    /// the version the delete left, never `0`.
    pub version: u64,
    /// Whether this anchor wrote what is recorded: its own mark is on it.
    pub ours: bool,
}

/// What a key table's anchor said when the table was first held to it
/// ([`FileKeyTable::anchor`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Anchored {
    /// There was none, and the table records anchoring nowhere: one is
    /// written now.
    New,
    /// The table was found at or past the generation it records.
    Current,
    /// The table was found below it: put back from an older copy, its
    /// ledger and its witnesses with it. It is treated as restored
    /// ([`KeyTable::restored`]).
    Restored {
        /// The generation the table was found at.
        table: u64,
        /// The generation the anchor records.
        anchor: u64,
    },
    /// There was none, and the table records writing one there: the record
    /// was removed, and whether the table was put back cannot be told. It
    /// is treated as restored, and the anchor is written afresh.
    Removed {
        /// The generation the table was found at.
        table: u64,
    },
    /// There was none, and the table records anchoring at another place:
    /// the configuration names a new one (L-1563). A disk rolled back with
    /// its configuration moved to a place never written would otherwise be
    /// taken for current, so whether the table was put back cannot be told
    /// either: it is treated as restored, and the anchor is written afresh
    /// at the new place.
    Moved {
        /// The generation the table was found at.
        table: u64,
        /// Where the table records anchoring before.
        from: Vec<String>,
        /// Where the configuration names now.
        to: String,
    },
}

/// The anchor a table writes at every change: what, the version its next
/// check-and-set names, and the highest generation it has recorded.
struct Anchor {
    anchor: Arc<dyn GenerationAnchor>,
    version: u64,
    seen: u64,
    /// Each realm's newest column generation it has recorded: never written
    /// lower either (L-1677), as a witness's (L-1566). The ledger a whole
    /// disk was rolled back with records the copy's, which is behind what
    /// the record told.
    columns_seen: BTreeMap<Realm, u32>,
    /// Whether `columns_seen` holds what the record may not (L-1777): sent
    /// with the next write, and until one that sends it is made, so a write
    /// that failed loses no column generation; the others send the
    /// generation alone.
    columns_unsent: bool,
}

impl Anchor {
    /// Record `generation`: a check-and-set of the version this process last
    /// wrote or read. A write refused, or whose answer did not arrive — a
    /// timeout, a reset, an answer without its version — may still have been
    /// made: OpenBao applied it, and this process holds the version before
    /// it, so every later check-and-set would be refused as another writer's
    /// move, until a restart. So the record is read again, and one this
    /// anchor wrote, at a generation this process asked for since it last
    /// knew the record, is this process's own write: its version is taken,
    /// and the generation written again if it is behind. Anything else —
    /// another writer's record, or no answer at all — stands refused.
    fn record(&mut self, generation: u64) -> Result<(), KeyError> {
        let columns = self.columns_unsent.then_some(&self.columns_seen);
        let refused = match self.anchor.write(generation, columns, self.version) {
            Ok(version) => {
                self.version = version;
                self.seen = generation;
                self.columns_unsent = false;
                return Ok(());
            }
            Err(e) => e,
        };
        let Ok(now) = self.anchor.read() else {
            return Err(refused);
        };
        match now.generation {
            Some(at) if now.ours && (self.seen..=generation).contains(&at) => {
                counted!("keytable.anchor writes whose answer was lost found made");
                self.version = now.version;
                self.seen = at;
                // Made: what it sent is recorded. Written again below the
                // generation asked for, it sends the columns again with it.
                if at < generation {
                    let columns = self.columns_unsent.then_some(&self.columns_seen);
                    self.version = self.anchor.write(generation, columns, self.version)?;
                    self.seen = generation;
                }
                self.columns_unsent = false;
                Ok(())
            }
            _ => Err(refused),
        }
    }
}

/// The block of nonce streams a key ring over a table held to a witness
/// reserves at a time (`KeyRingConfig::stream_block`). Every write of a
/// witnessed table ends with a second durable write, the witness's, on the
/// data volume — a block's reservation included, which holds that key's own
/// pool of streams in the ring and this table's writer for the whole of its
/// durable write (a reservation of another key waiting meanwhile is written
/// with every other one waiting after it, L-1534).
///
/// How often a key reserves is how many sealers its generation's pool hands
/// streams to (L-1579): a store makes one for each of its 16 writer shards
/// and each namespace a tenant writes, all drawn from the tenant's
/// generation's pool, and makes them again only after its own tenant's keys
/// change — a rotation, a shred, a namespace's drop, a binding — never
/// another tenant's. So a tenant reserves once at a start and once at each
/// of its own rotations for each `WITNESSED_STREAM_BLOCK / 16` namespaces it
/// writes: at 4096, a tenant of up to 256 namespaces reserves once, where a
/// block of 128 reserves once for each 8, eight times for 64, each a
/// witnessed write its new sealers wait for (measured, at 10,000 tenants,
/// by engram-store's `what_a_tenants_sealers_reserve_at_a_start_and_at_a_rotation`).
/// A reservation's own cost is the table's
/// (`what_a_witness_adds_to_a_nonce_stream_reservation`). What a longer
/// block costs is streams skipped: a process that stops leaves at most one
/// block of each key unused, and a key's generation has 2³² streams, about
/// a million stops' worth at 4096; a rotation starts a generation afresh.
pub const WITNESSED_STREAM_BLOCK: u32 = 4096;

/// The block of nonce streams a key ring over a table held to an anchor
/// outside the host reserves at a time (remediation plan L-1225): with
/// `custodian = "bao"`, every write of the table ends with a check-and-set in
/// OpenBao, a network round trip, made while the reserving key's pool and the
/// table's writer wait for it — and with the pool, its tenant's new sealers;
/// no other tenant's writer, since a store makes a sealer with no shard held
/// (L-1579). It cannot be put off: a record behind the table would miss a
/// rollback to a generation between the two, and the streams reserved past
/// it would be handed out again. So the round trip is spread over a block
/// of 4096, as a witnessed write is ([`WITNESSED_STREAM_BLOCK`]), which keeps
/// a sealer's share of it to a fraction of a microsecond at an OpenBao that
/// answers in milliseconds (measured by `what_an_anchor_adds_to_a_sealer`).
/// A process that stops leaves at most one block of each key unused: a key
/// has 2³² streams, a million stops' worth.
pub const ANCHORED_STREAM_BLOCK: u32 = 4096;

/// The block of nonce streams a key ring over a table held to no witness and no
/// anchor reserves at a time (L-1681): a server or a library database with no
/// data directory, whose table records none. Each reservation is still a
/// durable write of the table and its ledger — appended and synced (L-1777), or
/// the table rewritten whole once what was appended is as long as it, or 64 KiB
/// for a smaller one — that the reserving key's pool and its tenant's new
/// sealers wait for; and the sealers draw on that pool as they do over a
/// witnessed table, one for each of a store's 16 writer shards and each
/// namespace the tenant writes. So [`WITNESSED_STREAM_BLOCK`]'s reasoning sets
/// this block too: at 4096 a tenant of up to 256 namespaces reserves once at a
/// start, where the ring's default of 64 reserved once for each 4 namespaces.
/// The cost is the same as there: a process that stops leaves at most one block
/// of each key unused, and a key's generation has 2³² streams.
pub const UNWITNESSED_STREAM_BLOCK: u32 = 4096;

const WITNESS_MAGIC: &[u8; 8] = b"ENGRAMKW";
/// The witness's format: 2 adds each realm's newest column generation
/// (L-1566), 3 keeps them in a file beside it, named by their digest, which
/// it records in their place (L-1777): the witness itself, written whole at
/// every change, stays a few bytes however many realms have had a column
/// key. 4 adds a digest of the data directory it was written for, by its
/// canonical path (L-1854): the records of column generations made for a
/// directory go with the directory the table last wrote its witness in, not
/// with its path ([`FileKeyTable::witness`]). One of format 1 still
/// verifies, recording the generation alone, one of format 2 its column
/// generations in it, and one of format 3 naming no directory.
const WITNESS_VERSION: u8 = 4;
/// The magic, the version and the generation: what a witness of format 1
/// holds before its MAC.
const WITNESS_HEAD: usize = 17;

/// A witness the table writes at every change: where, keyed how, and the
/// highest generation it has recorded — never written lower.
struct Witness {
    at: PathBuf,
    /// What the table records it by ([`witness_name`]).
    name: String,
    mac: WitnessMac,
    seen: u64,
    /// Each realm's newest column generation it has recorded: never written
    /// lower either (L-1566). The ledger a whole keys directory was put back
    /// with records the copy's, which is behind what the witness told.
    columns_seen: BTreeMap<Realm, u32>,
    /// The digest of the file of column generations beside it that the
    /// witness on disk names (L-1777): rewritten only when they move.
    columns_written: Option<[u8; 32]>,
    /// The digest of the data directory it is in, which it names
    /// ([`directory_digest`]; L-1854).
    directory: [u8; WITNESS_DIRECTORY_BYTES],
}

impl Witness {
    /// Write the witness whole at `generation`, with every realm's newest
    /// column generation it has told — their file beside it written again
    /// only when they moved since it was last written.
    fn write_whole(&mut self, generation: u64) -> Result<(), KeyError> {
        let named =
            write_witness(&self.at, generation, &self.columns_seen, self.columns_written, &self.directory, &self.mac)
            .map_err(|e| unavailable(&format!("write the key table's witness {}", self.at.display()), e))?;
        self.columns_written = Some(named);
        self.seen = generation;
        Ok(())
    }
}

/// A file written whole and appended to since (L-1777) — the table, or its
/// ledger: where it is, where the next frame goes, and how long the file was
/// when it was last written whole. The file is opened for each frame and
/// closed after it: no handle on it is held between changes, which on
/// Windows would refuse another process's rename over the file — a second
/// server let in past the table's lock would then be refused by that, not
/// by the lock.
struct Appended {
    /// Where the file is: what is appended to must still be the file there.
    path: PathBuf,
    /// The end of the last whole frame: where the next is written.
    end: u64,
    /// The file's length when it was last written whole.
    whole: u64,
    /// Whether a frame's write began and did not finish: the file is then
    /// written whole before anything more is appended to it.
    torn: bool,
}

impl Appended {
    /// The file at `path`, `len` bytes long as it was just written whole.
    fn at(path: &Path, len: u64) -> Appended {
        Appended {
            path: path.to_path_buf(),
            end: len,
            whole: len,
            torn: false,
        }
    }

    /// Whether a frame of `n` bytes is appended rather than the file
    /// written whole: while the frames since it was last written whole are
    /// no longer than it was then — and never fewer than
    /// [`MIN_APPENDED`] bytes of them — so its rewrites are spread over as
    /// many changes as it is long, and none follows a frame cut short. And
    /// only while the file at its path is as long as this left it: one
    /// removed, or another put in its place, would take a change that no
    /// read of the path finds as one, where written whole it is made there
    /// again, or refused by name where its directory has gone.
    fn takes(&self, n: u64) -> bool {
        !self.torn
            && self.end - self.whole + n <= self.whole.max(MIN_APPENDED)
            && std::fs::metadata(&self.path).is_ok_and(|m| m.is_file() && m.len() == self.end)
    }

    /// Append `head`, then `check`, which makes it a frame, and sync the
    /// file. `between` runs once `head` is written: a crash there leaves a
    /// frame without its check, which a read takes for no frame. A file that
    /// does not open is written to not at all.
    fn append(&mut self, head: &[u8], check: &[u8], between: impl FnOnce()) -> std::io::Result<()> {
        use std::io::{Seek, SeekFrom, Write};
        let mut file = std::fs::OpenOptions::new().write(true).open(&self.path)?;
        self.torn = true;
        file.seek(SeekFrom::Start(self.end))?;
        file.write_all(head)?;
        between();
        file.write_all(check)?;
        synced(&file)?;
        self.end += (head.len() + check.len()) as u64;
        self.torn = false;
        Ok(())
    }
}

/// Sync `file`, a frame just appended to it, and count the sync once it has
/// returned. Every appended change is made durable through this, and the
/// count is made here, after the sync, as `engram_log::sync_parent_dir`
/// counts a directory's: what shows a change was synced before it was
/// acknowledged is the sync itself, not a count kept beside it.
fn synced(file: &std::fs::File) -> std::io::Result<()> {
    file.sync_data()?;
    counted!("keytable.appended changes synced");
    Ok(())
}

/// A change appended to the table's file (L-1777): what the changes that
/// recur at thousands of tenants change — a reservation's fence, a key's
/// making, and the record of the data directory a column generation was
/// made for (L-1795). Every other change rewrites the table whole, a
/// rewrap among them (the module docs).
#[derive(Clone)]
enum Change {
    /// A live row for a key the table held no row of: made.
    Row(KeyId, KeyRow),
    /// The fence of the key's nonce streams.
    Fence(KeyId, u32),
    /// The column generation made for a statement of the data directory
    /// named, whose catalogue does not name it yet.
    MadeFor(KeyId, String),
    /// That record ended: the commit that names the generation landed.
    Settled(KeyId),
}

/// Apply `changes` to `s`, in order.
fn apply_changes(s: &mut State, changes: &[Change]) {
    for c in changes {
        match c {
            Change::Row(id, row) => {
                s.rows.insert(*id, row.clone());
            }
            Change::Fence(id, fence) => {
                s.fences.insert(*id, *fence);
            }
            Change::MadeFor(id, dir) => {
                s.made_for.insert(*id, dir.clone());
            }
            Change::Settled(id) => {
                s.made_for.remove(id);
            }
        }
    }
}

/// Each realm's newest column generation among the live rows `changes`
/// write that is newer than `made` records, ascending: what a change of
/// them tells the ledger, every witness and the anchor.
fn columns_moved(made: &BTreeMap<Realm, u32>, changes: &[Change]) -> Vec<(Realm, u32)> {
    let mut moved: BTreeMap<Realm, u32> = BTreeMap::new();
    for c in changes {
        if let Change::Row(id, KeyRow::Live { .. }) = c {
            if engram_crypto::is_column_epoch(id.epoch) && made.get(&id.realm).is_none_or(|m| *m < id.epoch.0) {
                let newest = moved.entry(id.realm).or_insert(id.epoch.0);
                *newest = (*newest).max(id.epoch.0);
            }
        }
    }
    moved.into_iter().collect()
}

/// A frame of `body`: its length and its bytes, the frame's head, and the
/// check `check` makes of the head, which follows it.
fn framed(body: &[u8], check: impl FnOnce(&[u8]) -> [u8; 32]) -> (Vec<u8>, [u8; 32]) {
    let mut head = Vec::with_capacity(4 + body.len());
    head.extend_from_slice(&(body.len() as u32).to_be_bytes());
    head.extend_from_slice(body);
    let tag = check(&head);
    (head, tag)
}

/// The SHA-256 of `domain` and then `head`: a frame's check against a write
/// cut short, which is all the table's and the ledger's frames need — whoever
/// can write the keys directory can write the table whole.
fn digest(domain: &[u8], head: &[u8]) -> [u8; 32] {
    let mut ctx = ring::digest::Context::new(&ring::digest::SHA256);
    ctx.update(domain);
    ctx.update(head);
    let mut out = [0u8; 32];
    out.copy_from_slice(ctx.finish().as_ref());
    out
}

/// The frame of `b` at `at` — one [`framed`] made, its check after its
/// head — its body and where it ends; `None` for one cut short, or whose
/// check `check` makes of its head does not match, compared in constant
/// time.
fn next_frame(b: &[u8], at: usize, check: impl FnOnce(&[u8]) -> [u8; 32]) -> Option<(&[u8], usize)> {
    let len = u32::from_be_bytes(b.get(at..at.checked_add(4)?)?.try_into().ok()?) as usize;
    let end = at.checked_add(4)?.checked_add(len)?.checked_add(32).filter(|e| *e <= b.len())?;
    let (head, tag) = (&b[at..end - 32], &b[end - 32..end]);
    let want = check(head);
    (want.iter().zip(tag).fold(0u8, |d, (x, y)| d | (x ^ y)) == 0).then_some((&head[4..], end))
}

/// The frames of `b` from `at`, each whole one's body and where it ends, up
/// to the first [`next_frame`] does not read.
fn frames(b: &[u8], mut at: usize, mut check: impl FnMut(&[u8]) -> [u8; 32]) -> Vec<(&[u8], usize)> {
    let mut out = Vec::new();
    while let Some((body, end)) = next_frame(b, at, &mut check) {
        out.push((body, end));
        at = end;
    }
    out
}

/// What a witness records: the table's generation, and — from format 2 —
/// each realm's newest column generation the table has held a row of, as
/// the ledger keeps them.
struct WitnessRecord {
    generation: u64,
    columns_made: Option<BTreeMap<Realm, u32>>,
    /// The digest of the file of column generations it names, from format 3.
    columns_file: Option<[u8; 32]>,
    /// The digest of the data directory it was written for, from format 4
    /// ([`directory_digest`]; L-1854).
    directory: Option<[u8; WITNESS_DIRECTORY_BYTES]>,
}

/// Reservations of nonce streams waiting to be written (L-1534): every
/// reservation is a change of the table, a durable write, and one that
/// arrives while another is being written waits for it. Those waiting are
/// then written together, as one change, by whichever of them goes first —
/// so a reservation waits for at most the write in progress and its own,
/// not for every other key's ahead of it.
#[derive(Default)]
struct Reserving {
    /// Waiting for the next write, in the order asked: a ticket, the key,
    /// how many streams.
    waiting: Vec<(u64, KeyId, u32)>,
    /// What each reservation written got, by its ticket, until its caller
    /// takes it.
    done: BTreeMap<u64, Result<std::ops::Range<u32>, KeyError>>,
    /// The next ticket.
    next: u64,
    /// Whether a caller is writing a group of them now.
    leading: bool,
}

/// What one reservation written with others got, by its ticket.
type Reserved = (u64, Result<std::ops::Range<u32>, KeyError>);

/// The caller writing a group of reservations ([`Reserving`]): it hands back
/// what each got when it is dropped — or, should the write not have
/// finished, a refusal to each — so no caller waits for a write that ended.
struct Leading<'a> {
    table: &'a FileKeyTable,
    /// The writing caller's own ticket: unwinding, it takes no answer.
    own: u64,
    tickets: Vec<u64>,
    out: Option<Vec<Reserved>>,
}

impl Drop for Leading<'_> {
    fn drop(&mut self) {
        let mut r = self.table.reserving();
        r.leading = false;
        match self.out.take() {
            Some(out) => r.done.extend(out),
            None => {
                for t in self.tickets.iter().filter(|t| **t != self.own) {
                    r.done.insert(
                        *t,
                        Err(KeyError::Unavailable {
                            detail: format!(
                                "the write of the key table {} a reservation of nonce streams was part of did not finish",
                                self.table.path.display()
                            ),
                        }),
                    );
                }
            }
        }
        drop(r);
        self.table.reserved.notify_all();
    }
}

/// How the table may be used from this process.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Hold {
    /// Locked, and written as it changes.
    Serving,
    /// Read once, never written, never locked: a backup being verified.
    ReadOnly,
    /// Given back by [`KeyTable::release`]: nothing writes it any more.
    Released,
}

struct Inner {
    s: State,
    ledger: Ledger,
    hold: Hold,
    /// The exclusive lock, held while serving: dropping it gives it back.
    lock: Option<HeldLock>,
    /// The witness in each data directory the table is held to (L-1535):
    /// every one is written at every change.
    witnesses: Vec<Witness>,
    /// The anchor outside the host, once the table is held to one.
    anchor: Option<Anchor>,
    /// The generation the table was read at when it was opened, before this
    /// process wrote it: what the witness is compared with
    /// ([`FileKeyTable::witness`]).
    found_at: u64,
    /// The table's file and its ledger's as this process last wrote them,
    /// for a change to be appended to (L-1777): `None` until each is written
    /// at this build's format with nothing past it and a directory sync has
    /// made its rename durable (L-1956), and after a write of it that failed
    /// — the next change then writes it whole.
    journal: Option<Appended>,
    ledger_journal: Option<Appended>,
}

/// A durable [`KeyTable`] in a file.
///
/// A write holds the table's lock for the whole of its durable write — the
/// table's rename, the ledger's, the directory's sync and the witnesses' on
/// the data volume — and a read takes none of it (the P-keyring follow-up):
/// it reads the state the last write published once it was durable, so
/// memory still moves only once the disk has, and a key-cache miss, a
/// sealer's current generation or a listing never waits on a flush.
/// Reservations of nonce streams that wait on a write are written together
/// once it is done, in one change of the table (L-1534).
pub struct FileKeyTable {
    path: PathBuf,
    inner: Mutex<Inner>,
    /// What reads see: the state as of the last write, published at its end
    /// — a change appended applied to it, the table written whole swapped in
    /// — under a hold no longer than that, so a read never waits on a
    /// durable write.
    shown: RwLock<State>,
    /// Reservations waiting to be written together, and what each got.
    reserving: Mutex<Reserving>,
    /// Woken when a group of reservations has been written.
    reserved: Condvar,
}

fn unavailable(what: &str, e: impl std::fmt::Display) -> KeyError {
    KeyError::Unavailable {
        detail: format!("{what}: {e}"),
    }
}

/// `path` with `suffix` added to its file name: `keystore.table.lock`.
fn beside(path: &Path, suffix: &str) -> PathBuf {
    let mut name = path.file_name().unwrap_or_default().to_os_string();
    name.push(suffix);
    path.with_file_name(name)
}

/// The table's exclusive lock, as its holder keeps it: let go of when it is
/// dropped, for every handle to the file at once.
///
/// A lock on Unix is the open file's, shared by every handle to it, and a
/// child process holds a copy of every descriptor of its parent from its
/// fork until its exec. Closing the file gave the lock back only once that
/// copy was closed too: a table its holder had just let go of was still held
/// for that moment, and an opener in the same process was refused as by
/// another process (ledger L-2275; the data directory's lock, ledger
/// L-2146). An unlock lets go of it whoever else has the file open.
struct HeldLock(std::fs::File);

impl Drop for HeldLock {
    fn drop(&mut self) {
        // Best effort: where it fails, the file's close below gives the lock
        // back as it always did.
        let _ = self.0.unlock();
    }
}

/// Take the table's exclusive lock, or refuse by name.
fn lock(path: &Path) -> Result<HeldLock, KeyError> {
    let at = beside(path, ".lock");
    let f = crate::open_owner_only(&at)
        .map_err(|e| unavailable(&format!("open the key table's lock {}", at.display()), e))?;
    // A lock opened is kept as it is, so one a build before owner-only files
    // left open to others is closed to its owner here, or refused: whoever
    // may open the lock may hold it, and keep every server from its keys.
    crate::close_to_owner(&at, "the key table's lock").map_err(|detail| KeyError::Unavailable { detail })?;
    match f.try_lock() {
        Ok(()) => Ok(HeldLock(f)),
        Err(std::fs::TryLockError::WouldBlock) => {
            counted!("keytable.refused a second opener");
            Err(KeyError::Unavailable {
                detail: format!(
                    "the key table {} is held by another process — a server, a database or a tool \
                     already has it open (its lock {} is held). Two holders would each keep their \
                     own nonce-stream fences and seal two values under one key and one nonce: \
                     stop the other first",
                    path.display(),
                    at.display()
                ),
            })
        }
        Err(std::fs::TryLockError::Error(e)) => Err(unavailable(
            &format!("lock the key table {} (its lock {})", path.display(), at.display()),
            e,
        )),
    }
}

/// Read `path`: `None` when it does not exist, an error when it is not what
/// `decode` reads.
fn read<T>(path: &Path, what: &str, decode: impl Fn(&[u8]) -> Option<T>) -> Result<Option<T>, KeyError> {
    match std::fs::read(path) {
        Ok(b) => decode(&b)
            .map(Some)
            .ok_or_else(|| unavailable(&format!("{what} {}", path.display()), "not one this build wrote")),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(unavailable(&format!("read {what} {}", path.display()), e)),
    }
}

impl FileKeyTable {
    /// Open the table at `path` to serve from it, creating it empty if
    /// absent: lock it, re-apply its ledger's tombstones, and find whether it
    /// was restored from an older copy (see the module docs).
    ///
    /// Refused while another process holds it, and for a file that is not a
    /// key table — never read as an empty one, which would re-provision keys
    /// and orphan everything sealed under the old ones — or a table that is
    /// missing where its ledger says one was written. A table or ledger others
    /// can read — by its mode on Unix, by its access control list on Windows
    /// — is made readable by its owner only first, and one that cannot be is
    /// refused.
    pub fn open(path: &Path) -> Result<Self, KeyError> {
        let held = lock(path)?;
        // A table or ledger a build before owner-only files left readable by
        // others is closed to its owner, or refused.
        let ledger_at = beside(path, ".ledger");
        for (at, what) in [(path, "the key table"), (ledger_at.as_path(), "the key table's ledger")] {
            crate::close_to_owner(at, what).map_err(|detail| KeyError::Unavailable { detail })?;
        }
        let table = read(path, "the key table", decode_layout)?;
        let ledger = read(&ledger_at, "the key table's ledger", decode_ledger_layout)?;
        let (mut s, version, layout) = match (table, &ledger) {
            (Some(t), _) => t,
            (None, Some((l, _, _))) if l.generation > 0 => {
                return Err(KeyError::Unavailable {
                    detail: format!(
                        "the key table {} is missing, and its ledger records one written at \
                         generation {}: restore the table from its backup. Read as empty it \
                         would provision new keys and orphan everything sealed under the old ones",
                        path.display(),
                        l.generation
                    ),
                });
            }
            (None, _) => (State::default(), VERSION, Layout::default()),
        };
        let found_at = s.generation;
        let had_ledger = ledger.is_some();
        let (ledger, ledger_version, ledger_layout) = ledger.unwrap_or_default();
        let mut changed = apply_ledger(&mut s, &ledger);
        let holds_anything = !s.rows.is_empty() || !s.fences.is_empty();
        let restored = if had_ledger {
            ledger.generation > s.generation
        } else {
            // Nothing shows a table of this build without its ledger is the
            // latest. One from before the ledger is adopted as it is.
            version >= 2 && holds_anything
        };
        if restored {
            // Put back alone, the ledger newer: it tells what the table lost
            // of each realm's column generations. Without a ledger, or with
            // one from before it kept them, nothing tells it.
            let made = (had_ledger && ledger.columns_told).then_some(&ledger.columns_made);
            close_for_restore(&mut s, ledger.generation, made);
            changed = true;
        }
        let mut inner = Inner {
            s,
            ledger,
            hold: Hold::Serving,
            lock: Some(held),
            witnesses: Vec::new(),
            anchor: None,
            found_at,
            journal: None,
            ledger_journal: None,
        };
        let t = FileKeyTable {
            path: path.to_path_buf(),
            inner: Mutex::new(Inner {
                s: State::default(),
                ledger: Ledger::default(),
                hold: Hold::Serving,
                lock: None,
                witnesses: Vec::new(),
                anchor: None,
                found_at,
                journal: None,
                ledger_journal: None,
            }),
            shown: RwLock::new(State::default()),
            reserving: Mutex::new(Reserving::default()),
            reserved: Condvar::new(),
        };
        // Changes appended since either file was last written whole, or what
        // a write cut short left after them, are written whole into it here
        // (L-1777): a file read up to its last whole change is cut there, and
        // its changes after the open are appended to what it was written as.
        let appended = layout.appended() || ledger_layout.appended();
        if changed || appended || !had_ledger || inner.ledger.generation < inner.s.generation {
            let next = inner.s.clone();
            t.persist(&mut inner, next)?;
        } else if directory_synced(|| engram_log::sync_parent_dir(path)).is_ok() {
            // Appended to as they are, if this build wrote them so — once
            // their renames are durable (L-1956): the process that made them
            // may have stopped before its directory sync, and a change
            // appended to a file a power loss then takes back goes with it.
            // A sync that fails leaves both to the next change, written whole
            // and synced, which returns the failure if it fails again.
            if version == VERSION {
                inner.journal = Some(Appended::at(path, layout.len as u64));
            }
            if ledger_version == LEDGER_VERSION {
                inner.ledger_journal = Some(Appended::at(&ledger_at, ledger_layout.len as u64));
            }
        }
        t.publish(&inner);
        *t.inner.lock().unwrap_or_else(|e| e.into_inner()) = inner;
        Ok(t)
    }

    /// Open the table at `path` to read it and nothing else: no lock is
    /// taken, nothing is written, and every write is refused. For a BACKUP of
    /// a table — verifying it must change nothing in it — and for reading a
    /// table another process serves, which writes every change whole or
    /// appends it whole and checked: read up to its last whole change.
    ///
    /// The ledger beside the table, when there is one, is applied as
    /// [`FileKeyTable::open`] applies it, in memory only: its tombstones,
    /// shreds and destructions are re-applied, and a table older than it is
    /// reported [restored](KeyTable::restored), its fences closed. So a table
    /// put back from before a shred, which no server has opened since, opens
    /// nothing of the shredded realm to a reader either — `audit verify`, an
    /// export opened under a configuration that keeps no audit trail (one that
    /// keeps a trail holds the table), a data backup's keys. A backup kept apart from
    /// the ledger is read as it is.
    pub fn open_read_only(path: &Path) -> Result<Self, KeyError> {
        // The ledger before the table: a server that publishes both between
        // the two reads leaves the ledger read no further on than the table,
        // so a table is never taken for older than the ledger it was written
        // with.
        let ledger = read(&beside(path, ".ledger"), "the key table's ledger", decode_ledger)?;
        let (mut s, _) = read(path, "the key table", decode)?.ok_or_else(|| {
            unavailable(&format!("read the key table {}", path.display()), "it does not exist")
        })?;
        if let Some(l) = &ledger {
            apply_ledger(&mut s, l);
            if l.generation > s.generation {
                close_for_restore(&mut s, l.generation, l.columns_told.then_some(&l.columns_made));
            }
        }
        Ok(Self::to_read(path, s, ledger.unwrap_or_default()))
    }

    /// The copy of a key table `bytes` holds, to read it and nothing else, as
    /// [`FileKeyTable::open_read_only`] reads a file kept apart from its ledger:
    /// a backup being verified. No file is read.
    pub fn of_copy(bytes: &[u8]) -> Result<Self, KeyError> {
        let (s, _) = decode(bytes).ok_or_else(|| unavailable("the key table", "not one this build wrote"))?;
        Ok(Self::to_read(Path::new(""), s, Ledger::default()))
    }

    fn to_read(path: &Path, s: State, ledger: Ledger) -> Self {
        let found_at = s.generation;
        let shown = RwLock::new(s.clone());
        FileKeyTable {
            path: path.to_path_buf(),
            inner: Mutex::new(Inner {
                s,
                ledger,
                hold: Hold::ReadOnly,
                lock: None,
                witnesses: Vec::new(),
                anchor: None,
                found_at,
                journal: None,
                ledger_journal: None,
            }),
            shown,
            reserving: Mutex::new(Reserving::default()),
            reserved: Condvar::new(),
        }
    }

    /// Hold the table to its witness at `at` — a file in the data directory
    /// the table's keys serve, which a copy of the keys directory does not
    /// reach (the R4 review's F157.b) — and write it at every change from now
    /// on, after the table, so it is never ahead of a table that was written.
    /// A table found, as it was opened, below the generation the witness
    /// records was put back from an older copy with its ledger — whatever
    /// this process has written since: its fences are closed and it is reported
    /// [restored](KeyTable::restored), as a table below its ledger is, before
    /// anything is sealed. Called once the key ring can key `mac`, before
    /// the ring serves.
    ///
    /// Refused, by name, for a witness `mac` does not verify — altered, or
    /// written under other keys: whether the table was put back cannot be
    /// told. A witness that is not there is written now — and, where the
    /// table records writing one there before, the table is treated as
    /// restored first ([`Witnessed::Removed`]).
    ///
    /// A table may be held to the witnesses of several data directories — a
    /// command told none is held to every one the table records — and every
    /// one is written at each change from then on (L-1535). A witness also
    /// records each realm's newest column generation, as the ledger does: a
    /// table found below it was put back with its ledger, whose own record of
    /// them is the copy's, and what the witness records tells a column
    /// generation the restore lost from one never made (L-1566).
    ///
    /// The records of the column generations a column statement made for a
    /// data directory whose catalogue did not yet name them
    /// ([`KeyTable::put_new_made_for`]) go with the directory the table last
    /// wrote its witness in, not with its path (L-1854): the directory's
    /// start destroys each generation its records name that its catalogue
    /// does not, and only the catalogue of the directory whose statements
    /// made them can tell. So a witness names the data directory it was
    /// written for, and one found in another place lets go of the records
    /// made for this place, their generations left live — the directory that
    /// made them is not this one. Whether it takes the other's depends on
    /// that directory's place, since a move and a copy carry the same
    /// witness: one whose place holds a witness written for itself, the
    /// original left in place ([`Witnessed::Copied`]), is not handed them,
    /// and the original's next start, its witness then behind the table this
    /// one wrote, lets go of them, their generations left live; one that
    /// has left its place ([`Witnessed::Moved`]) hands them here when this is
    /// the witness of the table's latest generation, the directory as the
    /// table last served it, moved here. One found behind the table
    /// ([`Witnessed::Behind`]) lets go of this place's records too: the table
    /// was written since this directory's witness was, so its catalogue may
    /// be older than the commits they wait on. A copy booted elsewhere and
    /// renamed into the original's place carried a witness at the table's
    /// latest generation, and was handed the original's records, to destroy
    /// against its own older catalogue; so was a copy booted at a path of its
    /// own while the original stayed in place, which carried the original's
    /// witness.
    pub fn witness(&self, at: &Path, mac: WitnessMac) -> Result<Witnessed, KeyError> {
        let mut inner = self.inner();
        self.writable(&inner)?;
        let recorded = self.witness_record(at, &mac)?;
        let name = witness_name(at);
        let found = first_found(&inner, &name, recorded.as_ref());
        if matches!(found, Witnessed::Removed { .. }) {
            counted!("keytable.found a witness it had written removed");
        }
        let mut next = inner.s.clone();
        // Put back with its ledger: the witness tells what it lost of each
        // realm's column generations — one of format 1, or one removed,
        // tells nothing.
        match found {
            Witnessed::Restored { witness, .. } => {
                close_for_restore(&mut next, witness, recorded.as_ref().and_then(|w| w.columns_made.as_ref()));
            }
            Witnessed::Removed { table } => close_for_restore(&mut next, table, None),
            Witnessed::New
            | Witnessed::Current
            | Witnessed::Moved { .. }
            | Witnessed::Copied { .. }
            | Witnessed::Behind { .. } => {}
        }
        // The records of the column generations made for a data directory go
        // with the directory the table last wrote its witness in (L-1854). A
        // restore found let go of them all above.
        let here = directory_of(at);
        let here_digest = directory_digest(&here);
        let found = match recorded.as_ref() {
            Some(w) if found == Witnessed::Current => {
                let latest = w.generation >= inner.found_at;
                match w.directory.filter(|d| *d != here_digest) {
                    // Written for another directory: this one was moved here,
                    // or copied. A move leaves nothing in that directory's
                    // place, a copy leaves the original, and the two carry
                    // the same witness: only the place tells them apart.
                    Some(elsewhere) => {
                        let left_live = let_go_made_for(&mut next, &here);
                        let original = witnessed_at(&inner, &elsewhere);
                        let from = original.as_deref().and_then(Path::parent).map(|p| p.to_string_lossy().into_owned());
                        if !left_its_place(original.as_deref(), &elsewhere, &mac) {
                            Witnessed::Copied { from, left_live }
                        } else {
                            let rehomed = if latest { rehome_made_for(&mut next, &elsewhere, &here) } else { 0 };
                            Witnessed::Moved { from, rehomed, left_live }
                        }
                    }
                    None if !latest => match let_go_made_for(&mut next, &here) {
                        0 => Witnessed::Current,
                        left_live => Witnessed::Behind {
                            table: inner.found_at,
                            witness: w.generation,
                            left_live,
                        },
                    },
                    None => Witnessed::Current,
                }
            }
            _ => found,
        };
        next.witnessed.insert(name.clone());
        // Held again to a witness it is held to already, the one is kept.
        inner.witnesses.retain(|w| w.name != name);
        // The file of column generations it names, when it was there to read:
        // one gone is written afresh by the write below.
        let columns_written = recorded.as_ref().filter(|w| w.columns_made.is_some()).and_then(|w| w.columns_file);
        let (seen, columns_seen) = recorded.map_or((0, BTreeMap::new()), |w| (w.generation, w.columns_made.unwrap_or_default()));
        inner.witnesses.push(Witness {
            at: at.to_path_buf(),
            name: name.clone(),
            mac,
            seen,
            columns_seen,
            columns_written,
            directory: here_digest,
        });
        // Written now, through the write every change makes: a table that
        // changes no more this run is witnessed all the same.
        self.persist(&mut inner, next)?;
        // And what a write a crash cut short left beside it goes.
        if let Some(kept) = inner.witnesses.iter().find(|w| w.name == name).and_then(|w| w.columns_written) {
            sweep_witness_columns(at, kept);
        }
        Ok(found)
    }

    /// Take the table for one put back from an older copy, whatever its
    /// ledger, its witnesses and its anchor show (L-2613): every key's fence
    /// closed, and the table reported [restored](KeyTable::restored),
    /// durably, as one found below its ledger is — so the key ring moves
    /// every live realm to a fresh generation before anything is sealed, and
    /// a column's key stays closed until it is rotated. For a holder that
    /// knows what the table cannot show: a data directory restored from a
    /// backup, whose keys may be older than the last ones the server that
    /// wrote it used. What the copy lost of each realm's column generations
    /// is not told, as with a witness removed. Taken twice before the key
    /// ring settles it, it is one restore.
    pub fn treat_as_restored(&self) -> Result<(), KeyError> {
        let mut inner = self.inner();
        self.writable(&inner)?;
        let mut next = inner.s.clone();
        let at = next.generation;
        close_for_restore(&mut next, at, None);
        self.persist(&mut inner, next)
    }

    /// What holding the table to its witness at `at` would find
    /// ([`FileKeyTable::witness`]), found the same way and under the same
    /// refusal of a witness `mac` does not verify — and nothing more: no
    /// fence is closed, no record of a column generation let go of or handed
    /// on, and nothing written, the witness included. For a command that
    /// must not write the data directory or the table yet — a change of the
    /// key table's custodian checks the table before it takes the lock, and
    /// checks it again through the new custodian's keys, leaving the witness
    /// to the next start (P-custodian-migration) — over a table opened read
    /// only too.
    ///
    /// A witness written by a build whose format names no data directory is
    /// [`Witnessed::Current`] wherever it is found, as `witness` finds it.
    pub fn read_witness(&self, at: &Path, mac: WitnessMac) -> Result<Witnessed, KeyError> {
        let inner = self.inner();
        let recorded = self.witness_record(at, &mac)?;
        let found = first_found(&inner, &witness_name(at), recorded.as_ref());
        let Some(w) = recorded.as_ref().filter(|_| found == Witnessed::Current) else {
            return Ok(found);
        };
        // As `witness` classifies the records of the column generations made
        // for a data directory, counted and not let go of.
        let here = directory_of(at);
        let here_digest = directory_digest(&here);
        let latest = w.generation >= inner.found_at;
        let left_live = inner.s.made_for.values().filter(|d| **d == here).count();
        Ok(match w.directory.filter(|d| *d != here_digest) {
            Some(elsewhere) => {
                let original = witnessed_at(&inner, &elsewhere);
                let from = original.as_deref().and_then(Path::parent).map(|p| p.to_string_lossy().into_owned());
                if !left_its_place(original.as_deref(), &elsewhere, &mac) {
                    Witnessed::Copied { from, left_live }
                } else {
                    let rehomed = if latest {
                        inner.s.made_for.values().filter(|d| directory_digest(d) == elsewhere).count()
                    } else {
                        0
                    };
                    Witnessed::Moved { from, rehomed, left_live }
                }
            }
            None if !latest && left_live > 0 => Witnessed::Behind {
                table: inner.found_at,
                witness: w.generation,
                left_live,
            },
            None => Witnessed::Current,
        })
    }

    /// The witness at `at`, read and verified under `mac`: `None` where there
    /// is none, and refused by name where it does not verify.
    fn witness_record(&self, at: &Path, mac: &WitnessMac) -> Result<Option<WitnessRecord>, KeyError> {
        match std::fs::read(at) {
            Ok(b) => Ok(Some(decode_witness(&b, mac, at).ok_or_else(|| KeyError::Unavailable {
                detail: format!(
                    "the key table's witness {} does not verify under this server's keys: it was altered, or \
                     written beside other keys, so whether the key table {} was put back from an older copy \
                     cannot be told. Put back the witness the data directory was backed up with; or, once the \
                     keys directory is known to be the one this server last wrote, remove it, and the next \
                     start writes it afresh, treating the table as restored",
                    at.display(),
                    self.path.display()
                ),
            })?)),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(unavailable(&format!("read the key table's witness {}", at.display()), e)),
        }
    }

    /// Every place the table records holding its generation at
    /// ([`FileKeyTable::anchor`]), from the table and its ledger, as
    /// [`GenerationAnchor::place`] names it: what a record found at a place
    /// is told from another writer's by, before the table is held there.
    pub fn anchors(&self) -> Vec<String> {
        let inner = self.inner();
        inner.s.anchored.iter().chain(&inner.ledger.anchored).cloned().collect::<BTreeSet<_>>().into_iter().collect()
    }

    /// The table's generation now: one more at every change written.
    pub fn generation(&self) -> u64 {
        self.shown().generation
    }

    /// The generation the table was read at when it was opened, before this
    /// process wrote it — an open that rewrites a table holding appended
    /// changes writes it one past: what a command that read the table before
    /// it took the lock compares, to learn whether anything wrote the table
    /// between the two.
    pub fn generation_found(&self) -> u64 {
        self.inner().found_at
    }

    /// Hold the table to `anchor` — its generation recorded outside the host
    /// the table is served on, in OpenBao with `custodian = "bao"`
    /// (remediation plan L-1225) — and write it there at every change from
    /// now on, after the table, its ledger and its witnesses, each write a
    /// check-and-set of the version this process last wrote or read. A
    /// table found, as it was opened, below the generation the anchor
    /// records was put back from an older copy, its ledger and witnesses
    /// with it — the whole disk rolled back, which only something outside
    /// the host can see: its fences are closed and it is reported
    /// [restored](KeyTable::restored), as a table below its ledger is, before
    /// anything is sealed. One the table records anchoring at this place
    /// that finds nothing there is treated as restored too
    /// ([`Anchored::Removed`]), and so is one that records anchoring only
    /// elsewhere and finds nothing at this place ([`Anchored::Moved`]): a
    /// place never written tells nothing of how far the table had got. The
    /// record also holds each realm's newest column generation, as a witness
    /// does: a table found below it tells a column generation the rollback
    /// lost from one never made (L-1677).
    /// Called before the ring serves.
    ///
    /// Refused when the anchor cannot be read, and when a check-and-set
    /// write finds the record moved by another writer — another server over
    /// a table anchored at the same place — by name.
    pub fn anchor(&self, anchor: Arc<dyn GenerationAnchor>) -> Result<Anchored, KeyError> {
        let mut inner = self.inner();
        self.writable(&inner)?;
        let recorded = anchor.read()?;
        let place = anchor.place();
        let written_before = inner.s.anchored.contains(&place) || inner.ledger.anchored.contains(&place);
        let elsewhere: BTreeSet<&String> = inner.s.anchored.iter().chain(&inner.ledger.anchored).filter(|p| **p != place).collect();
        // Compared with the generation the table was FOUND at, as a witness
        // is: this process may have written it since it opened.
        let found = match recorded.generation {
            None if written_before => {
                counted!("keytable.found an anchor it had written removed");
                Anchored::Removed { table: inner.found_at }
            }
            // The configuration names a place the table never wrote, and it
            // anchored elsewhere (L-1563): found New, a disk rolled back
            // with its configuration moved was taken for current, its fences
            // rewound and the streams past them handed out again.
            None if !elsewhere.is_empty() => {
                counted!("keytable.found its anchor at a place it had never written");
                Anchored::Moved {
                    table: inner.found_at,
                    from: elsewhere.into_iter().cloned().collect(),
                    to: place.clone(),
                }
            }
            None => Anchored::New,
            Some(at) if at > inner.found_at => Anchored::Restored {
                table: inner.found_at,
                anchor: at,
            },
            Some(_) => Anchored::Current,
        };
        let mut next = inner.s.clone();
        // The whole disk put back: nothing on it tells what it lost, and the
        // record does (L-1677) — one an earlier build wrote, or one removed
        // or never written at this place, tells nothing.
        match &found {
            Anchored::Restored { anchor, .. } => close_for_restore(&mut next, *anchor, recorded.columns_made.as_ref()),
            Anchored::Removed { table } | Anchored::Moved { table, .. } => close_for_restore(&mut next, *table, None),
            Anchored::New | Anchored::Current => {}
        }
        next.anchored.insert(place);
        // A record removed keeps its version, which the next write names.
        inner.anchor = Some(Anchor {
            anchor,
            version: recorded.version,
            seen: recorded.generation.unwrap_or(0),
            columns_seen: recorded.columns_made.unwrap_or_default(),
            columns_unsent: true,
        });
        // Written now, through the write every change makes.
        self.persist(&mut inner, next)?;
        Ok(found)
    }

    /// Every witness the table records writing ([`FileKeyTable::witness`]),
    /// by its canonical path, from the table and its ledger: where the data
    /// directories it has served keep theirs. A command told no data
    /// directory holds the table to these.
    pub fn witnesses(&self) -> Vec<PathBuf> {
        let inner = self.inner();
        inner.s.witnessed.iter().chain(&inner.ledger.witnessed).map(PathBuf::from).collect::<BTreeSet<_>>().into_iter().collect()
    }

    fn inner(&self) -> std::sync::MutexGuard<'_, Inner> {
        self.inner.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// The state a read sees: the last write's, published once it was on
    /// disk. Taken with no wait on a write in progress: a write holds it only
    /// to publish, once it is durable.
    fn shown(&self) -> std::sync::RwLockReadGuard<'_, State> {
        self.shown.read().unwrap_or_else(|e| e.into_inner())
    }

    /// Show reads `inner`'s state, copied before the hold is taken and the
    /// state it replaces let go after it, so the hold is a swap.
    fn publish(&self, inner: &Inner) {
        let fresh = inner.s.clone();
        let gone = std::mem::replace(&mut *self.shown.write().unwrap_or_else(|e| e.into_inner()), fresh);
        drop(gone);
    }

    /// Show reads `changes`, appended at `generation` (L-1777): applied to
    /// what reads see, so publishing a change costs what it changed, not a
    /// copy of every tenant's rows.
    fn publish_changes(&self, generation: u64, changes: &[Change]) {
        let mut shown = self.shown.write().unwrap_or_else(|e| e.into_inner());
        apply_changes(&mut shown, changes);
        shown.generation = generation;
    }

    /// Refuse a write this table may not make.
    fn writable(&self, inner: &Inner) -> Result<(), KeyError> {
        match inner.hold {
            Hold::Serving => Ok(()),
            Hold::ReadOnly => Err(KeyError::Unavailable {
                detail: format!("the key table {} was opened read-only", self.path.display()),
            }),
            Hold::Released => Err(KeyError::Unavailable {
                detail: format!(
                    "the key table {} was given back when its database closed",
                    self.path.display()
                ),
            }),
        }
    }

    /// Make `next` the table: written at the next generation, then the
    /// ledger, then the directory synced, then the witness when the table is
    /// held to one, before this returns. When the TABLE could not be written
    /// nothing changed, in memory or on disk; when only the ledger, the
    /// directory sync or the witness failed the table on disk is `next`, and
    /// so is the memory, and the error is still returned — the change is
    /// there, but not yet shown durable. Neither file is appended to until a
    /// directory sync has made its rename durable (L-1956): after a sync
    /// that failed, the next change writes them whole again.
    fn persist(&self, inner: &mut Inner, next: State) -> Result<(), KeyError> {
        let before = inner.s.generation;
        let written = self.persist_unshown(inner, next);
        // Shown once the table on disk has moved — the whole write done, or
        // a step after the table's rename failed and the change is there all
        // the same — and never before.
        if inner.s.generation != before {
            self.publish(inner);
        }
        written
    }

    /// [`FileKeyTable::persist`], the state written and not yet shown.
    fn persist_unshown(&self, inner: &mut Inner, mut next: State) -> Result<(), KeyError> {
        // Every generation read is below the limit (`generation`), so one
        // more never overflows; it reaches the limit only from a table at
        // the last generation below it, which no count of rewrites reaches.
        let at = next.generation.max(inner.s.generation);
        let Some(generation) = at.checked_add(1).filter(|g| *g < engram_log::COUNTER_LIMIT) else {
            return Err(KeyError::Unavailable {
                detail: format!(
                    "the key table {} is at generation {at}, the last generation a key table reaches: \
                     no table is rewritten that often, so this one was crafted or damaged, and it is \
                     not written again",
                    self.path.display()
                ),
            });
        };
        next.generation = generation;
        // A record of a column generation made for a directory goes with its
        // live row (L-1795): a tombstone ends it, one an open re-applied from
        // the ledger among them.
        let State { made_for, rows, .. } = &mut next;
        made_for.retain(|id, _| matches!(rows.get(id), Some(KeyRow::Live { .. })));
        let mut ledger = inner.ledger.clone();
        ledger.generation = ledger.generation.max(next.generation);
        for (id, row) in &next.rows {
            if let KeyRow::Destroyed { destroyed_at_ms } = row {
                ledger.destroyed.entry(*id).or_insert(*destroyed_at_ms);
            }
        }
        for (realm, r) in &next.shreds {
            let entry = ledger.shreds.entry(*realm).or_insert_with(|| (r.begun_at_ms, Vec::new()));
            for c in &r.custodians {
                if !entry.1.contains(c) {
                    entry.1.push(c.clone());
                }
            }
        }
        for (id, at) in &next.doomed {
            ledger.doomed.entry(*id).or_insert(*at);
        }
        let destroyed = &ledger.destroyed;
        ledger.doomed.retain(|id, _| !destroyed.contains_key(id));
        ledger.sealed_dirs.extend(next.sealed_dirs.iter().cloned());
        ledger.witnessed.extend(next.witnessed.iter().cloned());
        ledger.anchored.extend(next.anchored.iter().cloned());
        for id in next.rows.keys().filter(|id| engram_crypto::is_column_epoch(id.epoch)) {
            let made = ledger.columns_made.entry(id.realm).or_insert(id.epoch.0);
            *made = (*made).max(id.epoch.0);
        }
        // And every generation a restore lost: made, though the table holds
        // no row of it (L-1566). Taken from the rows alone, the record fell
        // back to the copy's, and the witness was written with it — so the
        // same copy put back again, the witness still ahead of it, told the
        // lost generation for one never made.
        for (realm, ranges) in &next.lost {
            if let Some(upto) = ranges.iter().map(|(_, upto)| *upto).max() {
                let made = ledger.columns_made.entry(*realm).or_insert(upto);
                *made = (*made).max(upto);
            }
        }
        // From every row the table holds: kept from here on.
        ledger.columns_told = true;
        let tmp = self.path.with_extension("tmp");
        let whole = encode(&next);
        write_temporary(&tmp, &whole).map_err(|e| unavailable("write the key table", e))?;
        counted!("keytable.bytes written", whole.len() as u64);
        #[cfg(test)]
        tests::stall_a_write();
        crash_point("keytable.between_write_and_publish");
        // What was appended to goes with the file it was appended to: the
        // file written whole replaces it, and is appended to from its end.
        inner.journal = None;
        // On Windows the directory sync below does nothing, so each rename is
        // written through instead: on disk before it returns.
        #[cfg(windows)]
        let published = crate::windows::rename_written_through(&tmp, &self.path, true, crate::windows::Held::TheChange);
        #[cfg(not(windows))]
        let published = std::fs::rename(&tmp, &self.path);
        published.map_err(|e| unavailable("publish the key table", e))?;
        inner.s = next;
        crash_point("keytable.between_table_and_ledger");
        // The ledger after the table, so it is never ahead of a table that
        // was not put back — and one directory sync after both makes both
        // durable. A power loss before it that keeps only the ledger's rename
        // shows the table restored: its realms are rotated, nothing reissued.
        if ledger != inner.ledger || inner.ledger_journal.is_none() {
            // Its rename, then the one directory sync for both.
            self.write_ledger_whole(inner, ledger)?;
        } else {
            crash_point("keytable.between_publish_and_directory_sync");
            directory_synced(|| engram_log::sync_parent_dir(&self.path))?;
        }
        // Appended to only now that the rename is durable (L-1956): a change
        // appended and acknowledged before the directory sync, or after one
        // that failed, a power loss undoes with the rename. Until then the
        // next change writes the table whole, and its own sync makes this
        // rename durable too.
        inner.journal = Some(Appended::at(&self.path, whole.len() as u64));
        // The witnesses last, so none is ever ahead of a table that was not
        // written, or lower than it has been: every one the table is held to
        // (L-1535), each with the ledger's column generations (L-1566),
        // written whole.
        let Inner { s, ledger, witnesses, anchor, .. } = inner;
        for w in witnesses.iter_mut() {
            let generation = w.seen.max(s.generation);
            // Each realm's newest no lower than the witness has told, as its
            // generation: every one it recorded was made.
            for (realm, newest) in &ledger.columns_made {
                let seen = w.columns_seen.entry(*realm).or_insert(*newest);
                *seen = (*seen).max(*newest);
            }
            w.write_whole(generation)?;
        }
        // And the anchor outside the host, after everything on it, never
        // lower than it has been: a check-and-set of the version last
        // written, so another writer's move is refused, not overwritten —
        // with the ledger's column generations, as each witness (L-1677).
        if let Some(a) = anchor.as_mut() {
            let generation = a.seen.max(s.generation);
            for (realm, newest) in &ledger.columns_made {
                let seen = a.columns_seen.entry(*realm).or_insert(*newest);
                *seen = (*seen).max(*newest);
            }
            a.columns_unsent = true;
            a.record(generation)?;
        }
        Ok(())
    }

    /// Write `ledger` whole beside the table — through a synced temporary
    /// and a rename, written through on Windows, then the directory synced,
    /// which makes the table's rename before it durable too — and make it the
    /// table's, appended to from its end.
    fn write_ledger_whole(&self, inner: &mut Inner, ledger: Ledger) -> Result<(), KeyError> {
        let at = beside(&self.path, ".ledger");
        let tmp = beside(&self.path, ".ledger.tmp");
        let whole = encode_ledger(&ledger);
        write_temporary(&tmp, &whole).map_err(|e| unavailable("write the key table's ledger", e))?;
        counted!("keytable.bytes written", whole.len() as u64);
        inner.ledger_journal = None;
        #[cfg(windows)]
        // The table's rename has landed: held, the ledger leaves the change
        // made, and is written whole at the next (L-2043).
        let published = crate::windows::rename_written_through(&tmp, &at, true, crate::windows::Held::AfterTheChange);
        #[cfg(not(windows))]
        let published = std::fs::rename(&tmp, &at);
        published.map_err(|e| unavailable("publish the key table's ledger", e))?;
        inner.ledger = ledger;
        crash_point("keytable.between_publish_and_directory_sync");
        directory_synced(|| engram_log::sync_parent_dir(&self.path))?;
        // Appended to only once its rename is durable (L-1956), as the table.
        inner.ledger_journal = Some(Appended::at(&at, whole.len() as u64));
        Ok(())
    }

    /// Make `changes` the table's — a group of reservations' fences, a key's
    /// live row — at the next generation, by appending them to its file
    /// (L-1777), synced; then each change's generation, and each realm's
    /// newest column generation they moved, appended to the ledger and to
    /// every witness, and recorded by the anchor with no other realm's.
    /// Each is written whole instead where it is not appended to — this
    /// build has not written it whole since it was opened, a write of it
    /// failed, or as many bytes have been appended to it as it is long — as
    /// the table is when it is, through [`FileKeyTable::persist`]. As there:
    /// when the table's change could not be written nothing changed, in
    /// memory or on disk; when only what follows it failed the change is the
    /// table's, in memory and on disk, and the error is still returned.
    ///
    /// Nothing is copied that the changes do not touch: the table's state and
    /// what reads see take the changes in place, once the table's file holds
    /// them.
    fn persist_changes(&self, inner: &mut Inner, changes: Vec<Change>) -> Result<(), KeyError> {
        let at = inner.s.generation;
        let Some(generation) = at.checked_add(1).filter(|g| *g < engram_log::COUNTER_LIMIT) else {
            return Err(KeyError::Unavailable {
                detail: format!(
                    "the key table {} is at generation {at}, the last generation a key table reaches: \
                     no table is rewritten that often, so this one was crafted or damaged, and it is \
                     not written again",
                    self.path.display()
                ),
            });
        };
        let (head, check) = framed(&encode_changes(generation, &changes), |head| digest(CHANGE_DOMAIN, head));
        let n = (head.len() + check.len()) as u64;
        if !inner.journal.as_ref().is_some_and(|j| j.takes(n)) {
            let mut next = inner.s.clone();
            apply_changes(&mut next, &changes);
            return self.persist(inner, next);
        }
        #[cfg(test)]
        tests::stall_a_write();
        let journal = inner.journal.as_mut().expect("asked above");
        if let Err(e) = journal.append(&head, &check, || crash_point("keytable.between_write_and_publish")) {
            // Written whole next, past whatever this left.
            inner.journal = None;
            return Err(unavailable("append to the key table", e));
        }
        counted!("keytable.bytes written", n);
        counted!("keytable.changes appended");
        let moved = columns_moved(&inner.ledger.columns_made, &changes);
        apply_changes(&mut inner.s, &changes);
        inner.s.generation = generation;
        self.publish_changes(generation, &changes);
        crash_point("keytable.between_table_and_ledger");
        // The ledger after the table, so it is never ahead of a table that
        // was not put back.
        let (head, check) = framed(&encode_ledger_change(generation, &moved), |head| digest(LEDGER_CHANGE_DOMAIN, head));
        let n = (head.len() + check.len()) as u64;
        match inner.ledger_journal.as_mut().filter(|j| j.takes(n)) {
            Some(journal) => {
                if let Err(e) = journal.append(&head, &check, || {}) {
                    inner.ledger_journal = None;
                    return Err(unavailable("append to the key table's ledger", e));
                }
                counted!("keytable.bytes written", n);
                inner.ledger.generation = inner.ledger.generation.max(generation);
                for (realm, newest) in &moved {
                    let made = inner.ledger.columns_made.entry(*realm).or_insert(*newest);
                    *made = (*made).max(*newest);
                }
            }
            None => {
                let mut ledger = inner.ledger.clone();
                ledger.generation = ledger.generation.max(generation);
                for (realm, newest) in &moved {
                    let made = ledger.columns_made.entry(*realm).or_insert(*newest);
                    *made = (*made).max(*newest);
                }
                ledger.columns_told = true;
                self.write_ledger_whole(inner, ledger)?;
            }
        }
        // The witnesses last, then the anchor, as a change written whole
        // writes them, each with the realms' newest column generations this
        // change moved alone.
        let Inner { witnesses, anchor, .. } = inner;
        for w in witnesses.iter_mut() {
            let generation = w.seen.max(generation);
            for (realm, newest) in &moved {
                let seen = w.columns_seen.entry(*realm).or_insert(*newest);
                *seen = (*seen).max(*newest);
            }
            w.write_whole(generation)?;
        }
        if let Some(a) = anchor.as_mut() {
            let generation = a.seen.max(generation);
            for (realm, newest) in &moved {
                let seen = a.columns_seen.entry(*realm).or_insert(*newest);
                *seen = (*seen).max(*newest);
                a.columns_unsent = true;
            }
            a.record(generation)?;
        }
        Ok(())
    }

    /// [`KeyTable::put_new`], and, for a live row made for the data directory
    /// `made_for`, its record ([`KeyTable::put_new_made_for`]) in the same
    /// appended change.
    fn put_new_recorded(&self, id: KeyId, row: KeyRow, made_for: Option<&str>) -> Result<bool, KeyError> {
        // The look and the write under one hold of the table's lock, so of
        // two first writes the second finds the first's row and writes
        // nothing — and a shred recorded before it refuses it.
        let mut inner = self.inner();
        if inner.s.rows.contains_key(&id) {
            return Ok(false);
        }
        if matches!(row, KeyRow::Live { .. }) {
            if let Some(e) = live_row_refused(id, None, &inner.s.shreds, &inner.s.doomed) {
                return Err(e);
            }
        }
        self.writable(&inner)?;
        if matches!(row, KeyRow::Live { .. }) {
            // A key made, appended (L-1777), with the directory it was made
            // for in the same frame (L-1795): a crash leaves both or neither.
            let mut changes = vec![Change::Row(id, row)];
            changes.extend(made_for.map(|dir| Change::MadeFor(id, dir.to_string())));
            self.persist_changes(&mut inner, changes)?;
        } else {
            let mut next = inner.s.clone();
            next.rows.insert(id, row);
            self.persist(&mut inner, next)?;
        }
        Ok(true)
    }

    /// Apply `change` to a copy of the state and persist it; the memory
    /// state moves only once the table on disk has.
    fn change<T>(&self, change: impl FnOnce(&mut State) -> Result<T, KeyError>) -> Result<T, KeyError> {
        let mut inner = self.inner();
        self.writable(&inner)?;
        let mut next = inner.s.clone();
        let out = change(&mut next)?;
        self.persist(&mut inner, next)?;
        Ok(out)
    }

    fn reserving(&self) -> std::sync::MutexGuard<'_, Reserving> {
        self.reserving.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Write `group`, reservations of nonce streams that waited together
    /// ([`Reserving`]), as one change of the table: each refused alone that
    /// would be refused alone — its fence closed, its streams used up — and
    /// the rest written in one durable write, each getting its own block, or
    /// each the write's refusal. A key reserved twice in the group gets two
    /// blocks, one after the other.
    fn reserve_together(&self, group: &[(u64, KeyId, u32)]) -> Vec<Reserved> {
        let path = self.path.display().to_string();
        let mut inner = self.inner();
        if let Err(e) = self.writable(&inner) {
            return group.iter().map(|(t, _, _)| (*t, Err(e.clone()))).collect();
        }
        // Each member's block past the fence as the table holds it, or as an
        // earlier member of the group moved it: the fences the group moves,
        // appended as one change (L-1777).
        let mut fences: BTreeMap<KeyId, u32> = BTreeMap::new();
        let mut out = Vec::with_capacity(group.len());
        let mut taken = Vec::with_capacity(group.len());
        for &(ticket, id, n) in group {
            let fence = fences.get(&id).or_else(|| inner.s.fences.get(&id)).copied();
            match reserve_in(&inner.s.closed, fence, id, n, &path) {
                Ok(block) => {
                    fences.insert(id, block.end);
                    taken.push((ticket, block));
                }
                Err(e) => out.push((ticket, Err(e))),
            }
        }
        if taken.is_empty() {
            return out;
        }
        if taken.len() > 1 {
            counted!("keytable.reservations written with another", (taken.len() - 1) as u64);
        }
        let changes = fences.into_iter().map(|(id, fence)| Change::Fence(id, fence)).collect();
        match self.persist_changes(&mut inner, changes) {
            Ok(()) => out.extend(taken.into_iter().map(|(t, block)| (t, Ok(block)))),
            Err(e) => out.extend(taken.into_iter().map(|(t, _)| (t, Err(e.clone())))),
        }
        out
    }
}

/// Reserve `n` nonce streams of `id`, the table at `path` holding its fence
/// at `fence` and the keys whose fences a restore closed `closed`: the next
/// `n` past its fence, where the fence moves to. Refused for a key whose
/// fence a restore closed, and past the last stream.
fn reserve_in(
    closed: &BTreeSet<KeyId>,
    fence: Option<u32>,
    id: KeyId,
    n: u32,
    path: &str,
) -> Result<std::ops::Range<u32>, KeyError> {
    if closed.contains(&id) {
        return Err(KeyError::Unavailable {
            detail: format!(
                "the nonce streams of {id} were closed when the key table {path} was found \
                 restored from an older copy: streams past its fence may already have \
                 sealed values, so nothing more is sealed under {id}. A data key is \
                 rotated at boot; rotate a column's key (ROTATE COLUMN KEY)"
            ),
        });
    }
    let start = fence.unwrap_or(0);
    let end = start.checked_add(n).ok_or(KeyError::Unavailable {
        detail: format!("every nonce stream under {id} has been reserved"),
    })?;
    Ok(start..end)
}

/// Run `sync`, the sync of the directory that holds the table and its
/// ledger: what makes their renames durable against a power loss on Unix.
/// On Windows it does nothing, and each rename is written through instead.
/// The crate's own tests fail one here (L-1956).
fn directory_synced(sync: impl FnOnce() -> std::io::Result<()>) -> Result<(), KeyError> {
    #[cfg(test)]
    let sync = || tests::directory_sync_fault().and_then(|()| sync());
    sync().map_err(|e| unavailable("sync the key table's directory", e))
}

/// Write `bytes` to the temporary `tmp`, synced, readable by its owner only
/// ([`crate::create_owner_only`]): created new, after removing one a crash
/// left, so it is owner-only from its first instant, and the rename that
/// publishes it keeps that.
fn write_temporary(tmp: &Path, bytes: &[u8]) -> std::io::Result<()> {
    use std::io::Write;
    let _ = std::fs::remove_file(tmp);
    let mut f = crate::create_owner_only(tmp)?;
    f.write_all(bytes)?;
    f.sync_all()
}

/// What the table records witness `at` by: its canonical path — its
/// directory resolved, so two spellings of one directory are one witness —
/// or, for a directory that cannot be resolved, the path as given.
fn witness_name(at: &Path) -> String {
    at.parent()
        .filter(|p| !p.as_os_str().is_empty())
        .and_then(|p| std::fs::canonicalize(p).ok())
        .map(|p| p.join(at.file_name().unwrap_or_default()))
        .unwrap_or_else(|| at.to_path_buf())
        .display()
        .to_string()
}

/// What a witness's file of column generations begins with (format 3;
/// L-1777).
const WITNESS_COLUMNS_MAGIC: &[u8; 8] = b"ENGRAMKC";

/// What the digest a witness of format 3 names its column generations by
/// covers before their file's bytes.
const WITNESS_COLUMNS_DOMAIN: &[u8] = b"engram-keytable-witness-columns-v1";

/// What the digest a witness of format 4 names its data directory by covers
/// before the directory's canonical path (L-1854).
const WITNESS_DIRECTORY_DOMAIN: &[u8] = b"engram-keytable-witness-directory-v1";

/// How many bytes of that digest a witness keeps: enough to tell one
/// directory from another, and the witness, written whole at every change,
/// stays a few bytes.
const WITNESS_DIRECTORY_BYTES: usize = 16;

/// The data directory a witness at `at` is in, by its canonical path — the
/// name the records of the column generations made for it are kept under
/// ([`KeyTable::put_new_made_for`]), as the server names a directory.
fn directory_of(at: &Path) -> String {
    let parent = at.parent().filter(|p| !p.as_os_str().is_empty()).unwrap_or(Path::new("."));
    std::fs::canonicalize(parent)
        .map(|p| p.to_string_lossy().into_owned())
        .unwrap_or_else(|_| parent.display().to_string())
}

/// What a witness of format 4 names the data directory `name` by.
fn directory_digest(name: &str) -> [u8; WITNESS_DIRECTORY_BYTES] {
    let mut out = [0u8; WITNESS_DIRECTORY_BYTES];
    out.copy_from_slice(&digest(WITNESS_DIRECTORY_DOMAIN, name.as_bytes())[..WITNESS_DIRECTORY_BYTES]);
    out
}

/// Each realm's newest column generation, as a witness of format 3 keeps them
/// in a file beside it ([`witness_columns_at`]; L-1777): its magic, a count,
/// and each realm with its newest. Eight bytes a realm that has had a column
/// key, written only when one of them moves.
fn encode_witness_columns(columns_made: &BTreeMap<Realm, u32>) -> Vec<u8> {
    let mut out = Vec::with_capacity(12 + 8 * columns_made.len());
    out.extend_from_slice(WITNESS_COLUMNS_MAGIC);
    out.extend_from_slice(&(columns_made.len() as u32).to_be_bytes());
    for (realm, newest) in columns_made {
        out.extend_from_slice(&realm.0.to_be_bytes());
        out.extend_from_slice(&newest.to_be_bytes());
    }
    out
}

/// What [`encode_witness_columns`] wrote, or `None` for anything else.
fn decode_witness_columns(b: &[u8]) -> Option<BTreeMap<Realm, u32>> {
    let mut c = Cursor { b, at: 0, namespaced: true };
    if c.take(8)? != WITNESS_COLUMNS_MAGIC {
        return None;
    }
    let mut made = BTreeMap::new();
    for _ in 0..c.u32()? {
        let realm = Realm(c.u32()?);
        made.insert(realm, c.u32()?);
    }
    (c.at == b.len()).then_some(made)
}

/// Where the witness at `at` keeps the column generations whose digest is
/// `digest`: beside it, named by the digest, so a write of new ones never
/// replaces the ones the witness on disk names.
fn witness_columns_at(at: &Path, digest: &[u8; 32]) -> PathBuf {
    let hex: String = digest[..8].iter().map(|b| format!("{b:02x}")).collect();
    beside(at, &format!(".columns-{hex}"))
}

/// The witness of a table at `generation`, its realms' newest column
/// generations in the file beside it whose digest is `columns`
/// ([`witness_columns_at`]), written for the data directory whose digest is
/// `directory` ([`directory_digest`]; L-1854): its magic, version and
/// generation, the two digests, and their MAC under `mac` — the same 97
/// bytes however many realms have had a column key, so it is written whole
/// at every change (L-1777).
fn encode_witness(
    generation: u64,
    columns: &[u8; 32],
    directory: &[u8; WITNESS_DIRECTORY_BYTES],
    mac: &WitnessMac,
) -> Vec<u8> {
    let mut out = Vec::with_capacity(WITNESS_HEAD + 32 + WITNESS_DIRECTORY_BYTES + 32);
    out.extend_from_slice(WITNESS_MAGIC);
    out.push(WITNESS_VERSION);
    out.extend_from_slice(&generation.to_be_bytes());
    out.extend_from_slice(columns);
    out.extend_from_slice(directory);
    let tag = mac(&out);
    out.extend_from_slice(&tag);
    out
}

/// What a witness from [`encode_witness`] records — or one of format 2, its
/// column generations in it, or of format 1, the generation alone — or
/// `None` for anything else, one whose MAC does not verify under `mac`
/// included, compared in constant time: a writer to the data directory could
/// otherwise learn the MAC a byte at a time from how long a refusal took. The
/// column generations of one of format 3 are read from the file beside `at`
/// its digest names; one gone, or not the file the digest names, tells
/// nothing of them (`columns_made` is `None`), as a witness of format 1 does.
fn decode_witness(b: &[u8], mac: &WitnessMac, at: &Path) -> Option<WitnessRecord> {
    if b.len() < WITNESS_HEAD + 32 || &b[..8] != WITNESS_MAGIC || !(1..=WITNESS_VERSION).contains(&b[8]) {
        return None;
    }
    let (body, tag) = b.split_at(b.len() - 32);
    let differs = mac(body).iter().zip(tag).fold(0u8, |acc, (x, y)| acc | (x ^ y));
    if differs != 0 {
        return None;
    }
    let generation = u64::from_be_bytes(body[9..WITNESS_HEAD].try_into().ok()?);
    match b[8] {
        1 => (body.len() == WITNESS_HEAD).then_some(WitnessRecord {
            generation,
            columns_made: None,
            columns_file: None,
            directory: None,
        }),
        2 => {
            let mut c = Cursor {
                b: body,
                at: WITNESS_HEAD,
                namespaced: true,
            };
            let mut made = BTreeMap::new();
            for _ in 0..c.u32()? {
                let realm = Realm(c.u32()?);
                made.insert(realm, c.u32()?);
            }
            (c.at == body.len()).then_some(WitnessRecord {
                generation,
                columns_made: Some(made),
                columns_file: None,
                directory: None,
            })
        }
        version => {
            // Format 4 names the directory it was written for after the
            // column generations' digest; format 3 ends there.
            let tail = if version == 3 { 32 } else { 32 + WITNESS_DIRECTORY_BYTES };
            let rest = body.get(WITNESS_HEAD..).filter(|d| d.len() == tail)?;
            let named: [u8; 32] = rest[..32].try_into().ok()?;
            let directory: Option<[u8; WITNESS_DIRECTORY_BYTES]> = match version {
                3 => None,
                _ => Some(rest[32..].try_into().ok()?),
            };
            let columns_made = std::fs::read(witness_columns_at(at, &named))
                .ok()
                .filter(|bytes| digest(WITNESS_COLUMNS_DOMAIN, bytes) == named)
                .and_then(|bytes| decode_witness_columns(&bytes));
            Some(WitnessRecord {
                generation,
                columns_made,
                columns_file: Some(named),
                directory,
            })
        }
    }
}

/// Write the witness at `at`, recording `generation` and `columns_made`:
/// the column generations first, into a file of their own beside it named by
/// their digest ([`witness_columns_at`]), unless they are the ones written
/// last, `written`; then the witness, through a synced temporary created
/// owner-only, published by a rename — on Windows written through, each — and
/// its directory synced, as the table is, which makes both renames durable.
/// The file the witness named before is removed only then. The digest the
/// witness names.
fn write_witness(
    at: &Path,
    generation: u64,
    columns_made: &BTreeMap<Realm, u32>,
    written: Option<[u8; 32]>,
    directory: &[u8; WITNESS_DIRECTORY_BYTES],
    mac: &WitnessMac,
) -> std::io::Result<[u8; 32]> {
    let columns = encode_witness_columns(columns_made);
    let named = digest(WITNESS_COLUMNS_DOMAIN, &columns);
    if written != Some(named) {
        let file = witness_columns_at(at, &named);
        let tmp = beside(&file, ".tmp");
        write_temporary(&tmp, &columns)?;
        counted!("keytable.bytes written", columns.len() as u64);
        #[cfg(windows)]
        crate::windows::rename_written_through(&tmp, &file, true, crate::windows::Held::AfterTheChange)?;
        #[cfg(not(windows))]
        std::fs::rename(&tmp, &file)?;
    }
    let tmp = beside(at, ".tmp");
    let whole = encode_witness(generation, &named, directory, mac);
    write_temporary(&tmp, &whole)?;
    counted!("keytable.bytes written", whole.len() as u64);
    #[cfg(windows)]
    crate::windows::rename_written_through(&tmp, at, true, crate::windows::Held::AfterTheChange)?;
    #[cfg(not(windows))]
    std::fs::rename(&tmp, at)?;
    engram_log::sync_parent_dir(at)?;
    if let Some(old) = written.filter(|old| *old != named) {
        let _ = std::fs::remove_file(witness_columns_at(at, &old));
    }
    Ok(named)
}

/// Remove every file of column generations beside the witness at `at` but
/// the one it names, `keep`: what a write a crash cut short left before the
/// witness named it, and one an earlier start's write left. Each is named by
/// its digest, and none is the witness on disk's.
fn sweep_witness_columns(at: &Path, keep: [u8; 32]) {
    let (Some(dir), Some(name)) = (at.parent(), at.file_name().and_then(|n| n.to_str())) else {
        return;
    };
    let kept = witness_columns_at(at, &keep);
    let prefix = format!("{name}.columns-");
    let dir = if dir.as_os_str().is_empty() { Path::new(".") } else { dir };
    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };
    for e in entries.flatten() {
        let path = e.path();
        let ours = e.file_name().to_str().is_some_and(|n| n.starts_with(&prefix));
        if ours && path.file_name() != kept.file_name() {
            let _ = std::fs::remove_file(&path);
        }
    }
}

/// Bring `s` up to what `ledger` records, before anything reads it. Whether
/// anything changed.
fn apply_ledger(s: &mut State, ledger: &Ledger) -> bool {
    let mut changed = false;
    // Every key the ledger says was destroyed is destroyed, whatever the
    // table says: an older table holds the keys of a realm shredded since.
    for (id, at) in &ledger.destroyed {
        if !matches!(s.rows.get(id), Some(KeyRow::Destroyed { .. })) {
            s.rows.insert(*id, KeyRow::Destroyed { destroyed_at_ms: *at });
            s.doomed.remove(id);
            counted!("keytable.re-applied a tombstone the table had lost");
            changed = true;
        }
    }
    // And every shred and destruction it says began: an older table would
    // otherwise give a realm whose shred was under way its newer generations
    // back. Unfinished, so the key ring finishes it.
    for (realm, (at, custodians)) in &ledger.shreds {
        if !s.shreds.contains_key(realm) {
            s.shreds.insert(
                *realm,
                ShredRecord {
                    begun_at_ms: *at,
                    custodians: custodians.clone(),
                    complete: false,
                },
            );
            counted!("keytable.re-applied a shred the table had lost");
            changed = true;
        }
    }
    for (id, at) in &ledger.doomed {
        if !matches!(s.rows.get(id), Some(KeyRow::Destroyed { .. })) && !s.doomed.contains_key(id) {
            s.doomed.insert(*id, *at);
            counted!("keytable.re-applied a shred the table had lost");
            changed = true;
        }
    }
    // And every directory it says was encrypted: an older table would
    // otherwise let a directory whose marker was deleted be taken for one
    // never encrypted.
    for dir in &ledger.sealed_dirs {
        changed |= s.sealed_dirs.insert(dir.clone());
    }
    // And every witness it says the table wrote: an older table would
    // otherwise take that witness, removed, for one never written.
    for w in &ledger.witnessed {
        changed |= s.witnessed.insert(w.clone());
    }
    // And every anchor, as every witness.
    for a in &ledger.anchored {
        changed |= s.anchored.insert(a.clone());
    }
    changed
}

/// Write `row` for `id` into `s` as [`KeyTable::put`] does: a live row over
/// a tombstone, or for a doomed key, is refused; a tombstone ends `id`'s
/// recorded destruction.
fn write_row(s: &mut State, id: KeyId, row: KeyRow) -> Result<(), KeyError> {
    if matches!(row, KeyRow::Live { .. }) {
        if let Some(e) = live_row_refused(id, s.rows.get(&id), &s.shreds, &s.doomed) {
            return Err(e);
        }
    } else {
        s.doomed.remove(&id);
        s.made_for.remove(&id);
    }
    s.rows.insert(id, row);
    Ok(())
}

/// Let go of every record in `s` of a column generation made for the data
/// directory `dir` ([`KeyTable::put_new_made_for`]), leaving each generation
/// live, named by nothing: the directory found there is not the one the
/// table last served there, so its catalogue does not say whether the
/// commits they wait on landed (L-1854). How many.
fn let_go_made_for(s: &mut State, dir: &str) -> usize {
    let before = s.made_for.len();
    s.made_for.retain(|_, d| d != dir);
    let n = before - s.made_for.len();
    if n > 0 {
        counted!("keytable.column generations made for a data directory not found as the table last wrote it left live", n as u64);
    }
    n
}

/// Record for the data directory `dir` every record in `s` of a column
/// generation made for the directory whose digest is `from`
/// ([`directory_digest`]): the directory the table last served there,
/// moved to `dir`, nothing left in its place ([`left_its_place`]; L-1854).
/// How many.
fn rehome_made_for(s: &mut State, from: &[u8; WITNESS_DIRECTORY_BYTES], dir: &str) -> usize {
    let mut n = 0;
    for d in s.made_for.values_mut() {
        if directory_digest(d) == *from {
            *d = dir.to_string();
            n += 1;
        }
    }
    if n > 0 {
        counted!("keytable.column generations made for a data directory moved elsewhere recorded for it there", n as u64);
    }
    n
}

/// What the witness the table records as `name`, `recorded` as it was read,
/// says of the table before the records of the column generations made for
/// its data directory are looked at ([`FileKeyTable::witness`]): none there
/// and none written there before, none where one was, the table below it,
/// or the table at or past it.
///
/// Compared with the generation the table was FOUND at, not the one it is at
/// now (the review of the R4 review's F157.b): the open writes a table that is
/// ahead of its ledger on past both — a copy of the keys directory landing
/// between the two renames of one write catches it so — and this process may
/// have written it since, so a table put back one write behind its witness
/// would be taken for current, its rewound fences with it.
fn first_found(inner: &Inner, name: &str, recorded: Option<&WitnessRecord>) -> Witnessed {
    let written_before = inner.s.witnessed.contains(name) || inner.ledger.witnessed.contains(name);
    match recorded {
        None if written_before => Witnessed::Removed { table: inner.found_at },
        None => Witnessed::New,
        Some(w) if w.generation > inner.found_at => Witnessed::Restored {
            table: inner.found_at,
            witness: w.generation,
        },
        Some(_) => Witnessed::Current,
    }
}

/// The witness the table records writing, by its canonical path, in the
/// data directory whose digest is `digest` ([`directory_digest`]), or `None`
/// where it records none.
fn witnessed_at(inner: &Inner, digest: &[u8; WITNESS_DIRECTORY_BYTES]) -> Option<PathBuf> {
    inner
        .s
        .witnessed
        .iter()
        .chain(&inner.ledger.witnessed)
        .map(PathBuf::from)
        .find(|w| w.parent().is_some_and(|d| directory_digest(&d.to_string_lossy()) == *digest))
}

/// Whether the data directory whose digest is `digest`, whose witness the
/// table records writing at `at`, has left its place (L-1854): nothing is
/// there — a move leaves nothing behind — or a witness written for another
/// directory is, verified under `mac`, the place holding another directory
/// now. A witness there written for it — a copy was made of it, the
/// original left in place — or one that names no directory, does not
/// verify or cannot be read, and a place the table records no witness at,
/// cannot show it gone: its records stay with it, since a copy's start
/// would destroy against its older catalogue the generations they name.
fn left_its_place(at: Option<&Path>, digest: &[u8; WITNESS_DIRECTORY_BYTES], mac: &WitnessMac) -> bool {
    let Some(at) = at else {
        return false;
    };
    match std::fs::read(at) {
        Err(e) => e.kind() == std::io::ErrorKind::NotFound,
        Ok(b) => decode_witness(&b, mac, at).and_then(|w| w.directory).is_some_and(|d| d != *digest),
    }
}

/// A table found restored from an older copy: close the fence of every key
/// it holds — streams past them may already have sealed values — and mark
/// the restore pending, as of the generation its ledger had seen. And record
/// what it lost of each realm's column generations (remediation plan
/// L-1406): with `made`, each realm's newest column generation as a newer
/// ledger, a witness or the anchor's record records it, those past the
/// newest the table holds; without — beside a ledger from before it kept
/// column generations, caught by a witness or an anchor record an earlier
/// build wrote, or by one removed — whatever it does not hold, which nothing
/// can tell apart.
///
/// And let go of every record of a column generation made for a data
/// directory whose catalogue did not yet name it (L-1795), leaving each
/// generation live: the restore may have put the directory back too — a
/// whole disk rolled back, or a directory restored in the place of the one
/// that made it, whose witness is then gone — and a start that read the
/// older catalogue would destroy a generation the newer one names.
fn close_for_restore(s: &mut State, seen: u64, made: Option<&BTreeMap<Realm, u32>>) {
    counted!("keytable.found restored from an older copy");
    if !s.made_for.is_empty() {
        counted!("keytable.column generations made for a directory a restore left live", s.made_for.len() as u64);
        s.made_for.clear();
    }
    let ids: Vec<KeyId> = s.rows.keys().chain(s.fences.keys()).copied().collect();
    s.closed.extend(ids);
    s.pending = Some(s.pending.unwrap_or(0).max(seen));
    let Some(made) = made else {
        s.lost_untold = true;
        return;
    };
    // The newest column generation each realm holds, in one pass over the
    // rows: a pass for each realm `made` names was realms times rows, at
    // thousands of tenants each with a column key (the owner's scale rule).
    let mut holds: BTreeMap<Realm, u32> = BTreeMap::new();
    for id in s.rows.keys().filter(|id| engram_crypto::is_column_epoch(id.epoch)) {
        let newest = holds.entry(id.realm).or_insert(id.epoch.0);
        *newest = (*newest).max(id.epoch.0);
    }
    for (realm, newest) in made {
        let held = holds.get(realm).copied().unwrap_or(engram_crypto::COLUMN_EPOCHS.start - 1);
        if *newest > held {
            let ranges = s.lost.entry(*realm).or_default();
            if !ranges.contains(&(held, *newest)) {
                ranges.push((held, *newest));
            }
        }
    }
}

/// A key id: `realm ‖ epoch ‖ 0`, or `realm ‖ epoch ‖ 1 ‖ namespace` for a
/// namespace's key.
fn put_id(out: &mut Vec<u8>, id: KeyId) {
    out.extend_from_slice(&id.realm.0.to_be_bytes());
    out.extend_from_slice(&id.epoch.0.to_be_bytes());
    match id.ns {
        None => out.push(0),
        Some(ns) => {
            out.push(1);
            out.extend_from_slice(&ns.0.to_be_bytes());
        }
    }
}

fn encode(s: &State) -> Vec<u8> {
    let mut out = MAGIC.to_vec();
    out.push(VERSION);
    out.extend_from_slice(&s.generation.to_be_bytes());
    out.extend_from_slice(&(s.rows.len() as u32).to_be_bytes());
    for (id, row) in &s.rows {
        put_id(&mut out, *id);
        let r = row.encode();
        out.extend_from_slice(&(r.len() as u32).to_be_bytes());
        out.extend_from_slice(&r);
    }
    out.extend_from_slice(&(s.fences.len() as u32).to_be_bytes());
    for (id, f) in &s.fences {
        put_id(&mut out, *id);
        out.extend_from_slice(&f.to_be_bytes());
    }
    out.extend_from_slice(&(s.closed.len() as u32).to_be_bytes());
    for id in &s.closed {
        put_id(&mut out, *id);
    }
    match s.pending {
        None => out.push(0),
        Some(seen) => {
            out.push(1);
            out.extend_from_slice(&seen.to_be_bytes());
        }
    }
    out.extend_from_slice(&(s.shreds.len() as u32).to_be_bytes());
    for (realm, r) in &s.shreds {
        out.extend_from_slice(&realm.0.to_be_bytes());
        out.extend_from_slice(&r.begun_at_ms.to_be_bytes());
        out.push(u8::from(r.complete));
        put_names(&mut out, &r.custodians);
    }
    put_doomed(&mut out, &s.doomed);
    put_names(&mut out, &s.sealed_dirs.iter().cloned().collect::<Vec<_>>());
    put_names(&mut out, &s.opt_ins.iter().cloned().collect::<Vec<_>>());
    put_names(&mut out, &s.witnessed.iter().cloned().collect::<Vec<_>>());
    put_names(&mut out, &s.anchored.iter().cloned().collect::<Vec<_>>());
    out.extend_from_slice(&(s.lost.len() as u32).to_be_bytes());
    for (realm, ranges) in &s.lost {
        out.extend_from_slice(&realm.0.to_be_bytes());
        out.extend_from_slice(&(ranges.len() as u32).to_be_bytes());
        for (above, upto) in ranges {
            out.extend_from_slice(&above.to_be_bytes());
            out.extend_from_slice(&upto.to_be_bytes());
        }
    }
    out.push(u8::from(s.lost_untold));
    out.extend_from_slice(&(s.made_for.len() as u32).to_be_bytes());
    for (id, dir) in &s.made_for {
        put_id(&mut out, *id);
        put_name(&mut out, dir);
    }
    out
}

/// A name as a length and its bytes.
fn put_name(out: &mut Vec<u8>, name: &str) {
    out.extend_from_slice(&(name.len() as u16).to_be_bytes());
    out.extend_from_slice(name.as_bytes());
}

/// A count, then each name as a length and its bytes.
fn put_names(out: &mut Vec<u8>, names: &[String]) {
    out.extend_from_slice(&(names.len() as u32).to_be_bytes());
    for n in names {
        put_name(out, n);
    }
}

/// A count, then each doomed key and when it was doomed.
fn put_doomed(out: &mut Vec<u8>, doomed: &BTreeMap<KeyId, u64>) {
    out.extend_from_slice(&(doomed.len() as u32).to_be_bytes());
    for (id, at) in doomed {
        put_id(out, *id);
        out.extend_from_slice(&at.to_be_bytes());
    }
}

fn encode_ledger(l: &Ledger) -> Vec<u8> {
    let mut out = LEDGER_MAGIC.to_vec();
    out.push(LEDGER_VERSION);
    out.extend_from_slice(&l.generation.to_be_bytes());
    out.extend_from_slice(&(l.destroyed.len() as u32).to_be_bytes());
    for (id, at) in &l.destroyed {
        put_id(&mut out, *id);
        out.extend_from_slice(&at.to_be_bytes());
    }
    out.extend_from_slice(&(l.shreds.len() as u32).to_be_bytes());
    for (realm, (at, custodians)) in &l.shreds {
        out.extend_from_slice(&realm.0.to_be_bytes());
        out.extend_from_slice(&at.to_be_bytes());
        put_names(&mut out, custodians);
    }
    put_doomed(&mut out, &l.doomed);
    put_names(&mut out, &l.sealed_dirs.iter().cloned().collect::<Vec<_>>());
    put_names(&mut out, &l.witnessed.iter().cloned().collect::<Vec<_>>());
    put_names(&mut out, &l.anchored.iter().cloned().collect::<Vec<_>>());
    out.extend_from_slice(&(l.columns_made.len() as u32).to_be_bytes());
    for (realm, newest) in &l.columns_made {
        out.extend_from_slice(&realm.0.to_be_bytes());
        out.extend_from_slice(&newest.to_be_bytes());
    }
    out
}

struct Cursor<'a> {
    b: &'a [u8],
    at: usize,
    /// Whether a key id carries its namespace: from table format 4, ledger
    /// format 3.
    namespaced: bool,
}

impl<'a> Cursor<'a> {
    fn take(&mut self, n: usize) -> Option<&'a [u8]> {
        let s = self.b.get(self.at..self.at.checked_add(n)?)?;
        self.at += n;
        Some(s)
    }
    fn u32(&mut self) -> Option<u32> {
        Some(u32::from_be_bytes(self.take(4)?.try_into().ok()?))
    }
    fn u64(&mut self) -> Option<u64> {
        Some(u64::from_be_bytes(self.take(8)?.try_into().ok()?))
    }
    fn id(&mut self) -> Option<KeyId> {
        let (realm, epoch) = (Realm(self.u32()?), KeyEpoch(self.u32()?));
        if !self.namespaced {
            return Some(KeyId::new(realm, epoch));
        }
        match self.take(1)? {
            [0] => Some(KeyId::new(realm, epoch)),
            [1] => Some(KeyId::in_namespace(realm, Namespace(self.u32()?), epoch)),
            _ => None,
        }
    }
    fn names(&mut self) -> Option<Vec<String>> {
        let mut v = Vec::new();
        for _ in 0..self.u32()? {
            v.push(self.name()?);
        }
        Some(v)
    }
    fn name(&mut self) -> Option<String> {
        let n = u16::from_be_bytes(self.take(2)?.try_into().ok()?) as usize;
        String::from_utf8(self.take(n)?.to_vec()).ok()
    }
    fn doomed(&mut self) -> Option<BTreeMap<KeyId, u64>> {
        let mut m = BTreeMap::new();
        for _ in 0..self.u32()? {
            let id = self.id()?;
            m.insert(id, self.u64()?);
        }
        Some(m)
    }
}

/// A generation read from a table or its ledger, or `None` at or past the
/// limit the log's counters share (`engram_log::COUNTER_LIMIT`): one more at
/// every rewrite, no table comes near it, so one at or past it was crafted
/// or damaged — and below it, the next rewrite's number never overflows.
fn generation(g: u64) -> Option<u64> {
    (g < engram_log::COUNTER_LIMIT).then_some(g)
}

/// How a table's or a ledger's file is laid out (L-1777): where what was
/// written whole ends, where its last whole appended change ends, and how
/// long the file is — past that end is what a write cut short left.
#[derive(Debug, Default, Clone, Copy)]
struct Layout {
    whole: usize,
    end: usize,
    len: usize,
}

impl Layout {
    /// Whether anything follows what was written whole: a change appended,
    /// or what a write cut short left.
    fn appended(&self) -> bool {
        self.end > self.whole || self.len > self.end
    }
}

/// A change appended to the table ([`Change`]), as its frame holds it: its
/// generation, a count, and each change — a live row, `1`, its id and its
/// row's bytes; a fence, `2`, its id and the fence; a column generation made
/// for a directory, `3`, its id and the directory's name; that record ended,
/// `4`, its id.
fn encode_changes(generation: u64, changes: &[Change]) -> Vec<u8> {
    let mut out = Vec::with_capacity(12 + 96 * changes.len());
    out.extend_from_slice(&generation.to_be_bytes());
    out.extend_from_slice(&(changes.len() as u32).to_be_bytes());
    for c in changes {
        match c {
            Change::Row(id, row) => {
                out.push(1);
                put_id(&mut out, *id);
                let r = row.encode();
                out.extend_from_slice(&(r.len() as u32).to_be_bytes());
                out.extend_from_slice(&r);
            }
            Change::Fence(id, fence) => {
                out.push(2);
                put_id(&mut out, *id);
                out.extend_from_slice(&fence.to_be_bytes());
            }
            Change::MadeFor(id, dir) => {
                out.push(3);
                put_id(&mut out, *id);
                put_name(&mut out, dir);
            }
            Change::Settled(id) => {
                out.push(4);
                put_id(&mut out, *id);
            }
        }
    }
    out
}

/// What [`encode_changes`] wrote, or `None` for anything else: a row that is
/// not live among them included, which no change appends.
fn decode_changes(b: &[u8]) -> Option<(u64, Vec<Change>)> {
    let mut c = Cursor { b, at: 0, namespaced: true };
    let generation = c.u64()?;
    let mut changes = Vec::new();
    for _ in 0..c.u32()? {
        match c.take(1)? {
            [1] => {
                let id = c.id()?;
                let len = c.u32()? as usize;
                let row = KeyRow::decode(c.take(len)?)?;
                if !matches!(row, KeyRow::Live { .. }) {
                    return None;
                }
                changes.push(Change::Row(id, row));
            }
            [2] => {
                let id = c.id()?;
                changes.push(Change::Fence(id, c.u32()?));
            }
            [3] => {
                let id = c.id()?;
                changes.push(Change::MadeFor(id, c.name()?));
            }
            [4] => changes.push(Change::Settled(c.id()?)),
            _ => return None,
        }
    }
    (c.at == b.len()).then_some((generation, changes))
}

/// Whether `changes` may follow `s`, as the table's writer makes them: each
/// one generation on, and no live row over a key destroyed, doomed or of a
/// realm whose shred is recorded, which the writer refuses
/// ([`live_row_refused`]). A frame that breaks it is read as no change, and
/// nothing after it either.
fn follows(s: &State, generation_of: u64, changes: &[Change]) -> bool {
    generation(generation_of).is_some()
        && s.generation.checked_add(1) == Some(generation_of)
        && changes.iter().all(|c| match c {
            Change::Row(id, _) => live_row_refused(*id, s.rows.get(id), &s.shreds, &s.doomed).is_none(),
            Change::Fence(..) | Change::MadeFor(..) | Change::Settled(..) => true,
        })
}

/// A table and the format it was written in.
fn decode(b: &[u8]) -> Option<(State, u8)> {
    decode_layout(b).map(|(s, version, _)| (s, version))
}

/// [`decode`], with how the file is laid out: from format 9, the table as
/// written whole and then each change appended after it, up to the first
/// that a write cut short or that does not follow ([`follows`]).
fn decode_layout(b: &[u8]) -> Option<(State, u8, Layout)> {
    let mut c = Cursor { b, at: 0, namespaced: false };
    if c.take(8)? != MAGIC {
        return None;
    }
    let version = c.take(1)?[0];
    c.namespaced = version >= 4;
    let mut s = State::default();
    match version {
        1 => {}
        2..=VERSION => s.generation = generation(c.u64()?)?,
        _ => return None,
    }
    for _ in 0..c.u32()? {
        let id = c.id()?;
        let len = c.u32()? as usize;
        s.rows.insert(id, KeyRow::decode(c.take(len)?)?);
    }
    for _ in 0..c.u32()? {
        let id = c.id()?;
        s.fences.insert(id, c.u32()?);
    }
    if version >= 2 {
        for _ in 0..c.u32()? {
            s.closed.insert(c.id()?);
        }
        s.pending = match c.take(1)? {
            [0] => None,
            [1] => Some(generation(c.u64()?)?),
            _ => return None,
        };
    }
    if version >= 3 {
        for _ in 0..c.u32()? {
            let realm = Realm(c.u32()?);
            let begun_at_ms = c.u64()?;
            let complete = match c.take(1)? {
                [0] => false,
                [1] => true,
                _ => return None,
            };
            let custodians = c.names()?;
            s.shreds.insert(
                realm,
                ShredRecord {
                    begun_at_ms,
                    custodians,
                    complete,
                },
            );
        }
        s.doomed = c.doomed()?;
    }
    if version >= 5 {
        s.sealed_dirs = c.names()?.into_iter().collect();
    }
    if version >= 6 {
        s.opt_ins = c.names()?.into_iter().collect();
    }
    if version >= 7 {
        s.witnessed = c.names()?.into_iter().collect();
    }
    if version >= 8 {
        s.anchored = c.names()?.into_iter().collect();
        for _ in 0..c.u32()? {
            let realm = Realm(c.u32()?);
            let mut ranges = Vec::new();
            for _ in 0..c.u32()? {
                ranges.push((c.u32()?, c.u32()?));
            }
            s.lost.insert(realm, ranges);
        }
        s.lost_untold = match c.take(1)? {
            [0] => false,
            [1] => true,
            _ => return None,
        };
    } else if !s.closed.is_empty() || s.pending.is_some() {
        // A table of an earlier format that was found restored — its fences
        // closed, or its restore not yet settled — recorded nothing of what
        // the restore lost: any column generation it holds no row of may be
        // one, and a catalogue still names it (remediation plan L-1406).
        s.lost_untold = true;
    }
    if version >= 10 {
        for _ in 0..c.u32()? {
            let id = c.id()?;
            s.made_for.insert(id, c.name()?);
        }
    }
    if version < 9 {
        let all = c.at;
        return (all == b.len()).then_some((s, version, Layout { whole: all, end: all, len: all }));
    }
    let whole = c.at;
    let mut end = whole;
    for (body, at) in frames(b, whole, |head| digest(CHANGE_DOMAIN, head)) {
        let Some((generation_of, changes)) = decode_changes(body).filter(|(g, ch)| follows(&s, *g, ch)) else {
            break;
        };
        apply_changes(&mut s, &changes);
        s.generation = generation_of;
        end = at;
    }
    Some((s, version, Layout { whole, end, len: b.len() }))
}

/// A change's generation appended to the ledger (L-1777), as its frame
/// holds it: the generation, a count, and each realm whose newest column
/// generation the change moved, with it.
fn encode_ledger_change(generation: u64, moved: &[(Realm, u32)]) -> Vec<u8> {
    let mut out = Vec::with_capacity(12 + 8 * moved.len());
    out.extend_from_slice(&generation.to_be_bytes());
    out.extend_from_slice(&(moved.len() as u32).to_be_bytes());
    for (realm, newest) in moved {
        out.extend_from_slice(&realm.0.to_be_bytes());
        out.extend_from_slice(&newest.to_be_bytes());
    }
    out
}

/// What [`encode_ledger_change`] wrote — or a witness's appended record,
/// which holds the same — or `None` for anything else.
fn decode_ledger_change(b: &[u8]) -> Option<(u64, Vec<(Realm, u32)>)> {
    let mut c = Cursor { b, at: 0, namespaced: true };
    let generation = c.u64()?;
    let mut moved = Vec::new();
    for _ in 0..c.u32()? {
        let realm = Realm(c.u32()?);
        moved.push((realm, c.u32()?));
    }
    (c.at == b.len()).then_some((generation, moved))
}

fn decode_ledger(b: &[u8]) -> Option<Ledger> {
    decode_ledger_layout(b).map(|(l, _, _)| l)
}

/// [`decode_ledger`], with its format and how its file is laid out: from
/// format 7, the ledger as written whole and then each change's generation
/// appended after it, up to the first cut short or not past the one before.
fn decode_ledger_layout(b: &[u8]) -> Option<(Ledger, u8, Layout)> {
    let mut c = Cursor { b, at: 0, namespaced: false };
    if c.take(8)? != LEDGER_MAGIC {
        return None;
    }
    let version = c.take(1)?[0];
    if !(1..=LEDGER_VERSION).contains(&version) {
        return None;
    }
    c.namespaced = version >= 3;
    let mut l = Ledger {
        generation: generation(c.u64()?)?,
        ..Ledger::default()
    };
    for _ in 0..c.u32()? {
        let id = c.id()?;
        l.destroyed.insert(id, c.u64()?);
    }
    if version >= 2 {
        for _ in 0..c.u32()? {
            let realm = Realm(c.u32()?);
            let at = c.u64()?;
            l.shreds.insert(realm, (at, c.names()?));
        }
        l.doomed = c.doomed()?;
    }
    if version >= 4 {
        l.sealed_dirs = c.names()?.into_iter().collect();
    }
    if version >= 5 {
        l.witnessed = c.names()?.into_iter().collect();
    }
    if version >= 6 {
        l.anchored = c.names()?.into_iter().collect();
        for _ in 0..c.u32()? {
            let realm = Realm(c.u32()?);
            l.columns_made.insert(realm, c.u32()?);
        }
        l.columns_told = true;
    }
    if version < 7 {
        let all = c.at;
        return (all == b.len()).then_some((l, version, Layout { whole: all, end: all, len: all }));
    }
    let whole = c.at;
    let mut end = whole;
    for (body, at) in frames(b, whole, |head| digest(LEDGER_CHANGE_DOMAIN, head)) {
        let Some((generation_of, moved)) =
            decode_ledger_change(body).filter(|(g, _)| generation(*g).is_some() && *g > l.generation)
        else {
            break;
        };
        l.generation = generation_of;
        for (realm, newest) in moved {
            let made = l.columns_made.entry(realm).or_insert(newest);
            *made = (*made).max(newest);
        }
        end = at;
    }
    Some((l, version, Layout { whole, end, len: b.len() }))
}

/// Every data directory the key table at `path` records encrypted at rest,
/// with what its ledger records (remediation plan L6) — read without the
/// table's lock, as [`FileKeyTable::open_read_only`] reads, so a boot that
/// serves a directory with encryption off, and opens no key ring, still
/// learns whether the directory's marker was deleted. Empty where neither
/// file exists; refused for a file that is not one this build wrote.
pub fn recorded_sealed_directories(path: &Path) -> Result<BTreeSet<String>, KeyError> {
    let mut dirs = read(path, "the key table", decode)?.map(|(s, _)| s.sealed_dirs).unwrap_or_default();
    if let Some(l) = read(&beside(path, ".ledger"), "the key table's ledger", decode_ledger)? {
        dirs.extend(l.sealed_dirs);
    }
    Ok(dirs)
}

/// Every data directory whose opt-in to encryption at rest the key table at
/// `path` records begun and not yet finished ([`KeyTable::record_opt_in`];
/// remediation plan L6) — read without the table's lock, as
/// [`recorded_sealed_directories`] reads. Empty where the table does not
/// exist; refused for a file that is not one this build wrote.
pub fn recorded_opt_ins(path: &Path) -> Result<BTreeSet<String>, KeyError> {
    Ok(read(path, "the key table", decode)?.map(|(s, _)| s.opt_ins).unwrap_or_default())
}

impl KeyTable for FileKeyTable {
    fn get(&self, id: KeyId) -> Result<Option<KeyRow>, KeyError> {
        Ok(self.shown().rows.get(&id).cloned())
    }

    fn put(&self, id: KeyId, row: KeyRow) -> Result<(), KeyError> {
        // Not durable, so not done: the memory state moves with the file.
        self.put_all(vec![(id, row)])
    }

    fn put_all(&self, rows: Vec<(KeyId, KeyRow)>) -> Result<(), KeyError> {
        // One write of the file for them all, all or none: a write per row
        // cost a root rotation of N rows N durable writes.
        if rows.is_empty() {
            return Ok(());
        }
        let mut inner = self.inner();
        self.writable(&inner)?;
        // Live rows of keys the table holds no row of — keys made — are
        // appended (L-1777), each refused as the whole table's write refuses
        // it. Anything else is written whole: a tombstone ends a recorded
        // destruction, and a row that replaces another's wrapping — a root
        // rotation's, a realm's keys moved to another custodian or back —
        // must leave no old wrapping in the file, which an appended change
        // leaves in what the file holds written whole (the module docs).
        let mut ids = BTreeSet::new();
        let made = rows
            .iter()
            .all(|(id, row)| matches!(row, KeyRow::Live { .. }) && !inner.s.rows.contains_key(id) && ids.insert(*id));
        if made {
            for (id, _) in &rows {
                if let Some(e) = live_row_refused(*id, None, &inner.s.shreds, &inner.s.doomed) {
                    return Err(e);
                }
            }
            return self.persist_changes(&mut inner, rows.into_iter().map(|(id, row)| Change::Row(id, row)).collect());
        }
        let mut next = inner.s.clone();
        rows.into_iter().try_for_each(|(id, row)| write_row(&mut next, id, row))?;
        self.persist(&mut inner, next)
    }

    fn put_new(&self, id: KeyId, row: KeyRow) -> Result<bool, KeyError> {
        self.put_new_recorded(id, row, None)
    }

    fn put_new_made_for(&self, id: KeyId, row: KeyRow, dir: &str) -> Result<bool, KeyError> {
        self.put_new_recorded(id, row, Some(dir))
    }

    fn settle_made_for(&self, ids: &[KeyId]) -> Result<(), KeyError> {
        let mut inner = self.inner();
        let settled: Vec<Change> =
            ids.iter().filter(|id| inner.s.made_for.contains_key(id)).map(|id| Change::Settled(*id)).collect();
        if settled.is_empty() {
            return Ok(());
        }
        self.writable(&inner)?;
        self.persist_changes(&mut inner, settled)
    }

    fn made_for(&self, dir: &str) -> Result<Vec<KeyId>, KeyError> {
        let s = self.shown();
        Ok(s.made_for
            .iter()
            .filter(|(id, d)| {
                d.as_str() == dir
                    && matches!(s.rows.get(id), Some(KeyRow::Live { .. }))
                    && live_row_refused(**id, None, &s.shreds, &s.doomed).is_none()
            })
            .map(|(id, _)| *id)
            .collect())
    }

    fn begin_shred(&self, realm: Realm, record: ShredRecord) -> Result<(), KeyError> {
        self.change(|s| {
            merge_shred(&mut s.shreds, realm, record);
            Ok(())
        })?;
        counted!("keytable.shreds recorded");
        Ok(())
    }

    fn finish_shred(&self, realm: Realm) -> Result<(), KeyError> {
        if self.shown().shreds.get(&realm).is_none_or(|r| r.complete) {
            return Ok(());
        }
        self.change(|s| {
            if let Some(r) = s.shreds.get_mut(&realm) {
                r.complete = true;
            }
            Ok(())
        })
    }

    fn shreds(&self) -> Result<BTreeMap<Realm, ShredRecord>, KeyError> {
        Ok(self.shown().shreds.clone())
    }

    fn begin_destroy(&self, ids: &[KeyId], at_ms: u64) -> Result<(), KeyError> {
        self.change(|s| {
            for id in ids {
                if !matches!(s.rows.get(id), Some(KeyRow::Destroyed { .. })) {
                    s.doomed.entry(*id).or_insert(at_ms);
                }
            }
            Ok(())
        })
    }

    fn pending_destroys(&self) -> Result<Vec<KeyId>, KeyError> {
        Ok(self.shown().doomed.keys().copied().collect())
    }

    fn doomed(&self, id: KeyId) -> Result<bool, KeyError> {
        let s = self.shown();
        Ok(s.doomed.contains_key(&id)
            || (s.shreds.contains_key(&id.realm) && !matches!(s.rows.get(&id), Some(KeyRow::Destroyed { .. }))))
    }

    fn epochs(&self, realm: Realm) -> Result<Vec<KeyEpoch>, KeyError> {
        // The realm's own rows alone: every sealer a store makes asks this,
        // and a table of thousands of tenants is not read whole for each.
        Ok(self.shown().rows.range(KeyId::own_keys_of(realm)).map(|(id, _)| id.epoch).collect())
    }

    fn keys(&self, realm: Realm) -> Result<Vec<KeyId>, KeyError> {
        Ok(self.shown().rows.range(KeyId::every_key_of(realm)).map(|(id, _)| *id).collect())
    }

    fn realms(&self) -> Result<Vec<Realm>, KeyError> {
        let mut v: Vec<Realm> = self.shown().rows.keys().map(|id| id.realm).collect();
        v.dedup();
        Ok(v)
    }

    fn reserve_streams(&self, id: KeyId, n: u32) -> Result<std::ops::Range<u32>, KeyError> {
        // Written with every other reservation waiting when the write in
        // progress ends, by whichever of them goes first (L-1534).
        let mut r = self.reserving();
        let ticket = r.next;
        r.next += 1;
        r.waiting.push((ticket, id, n));
        loop {
            if let Some(out) = r.done.remove(&ticket) {
                return out;
            }
            if r.leading {
                r = self.reserved.wait(r).unwrap_or_else(|e| e.into_inner());
                continue;
            }
            r.leading = true;
            let group = std::mem::take(&mut r.waiting);
            drop(r);
            let mut lead = Leading {
                table: self,
                own: ticket,
                tickets: group.iter().map(|(t, _, _)| *t).collect(),
                out: None,
            };
            lead.out = Some(self.reserve_together(&group));
            drop(lead);
            r = self.reserving();
        }
    }

    fn restored(&self) -> bool {
        self.shown().pending.is_some()
    }

    fn settle_restore(&self) -> Result<(), KeyError> {
        let mut inner = self.inner();
        let Some(seen) = inner.s.pending else {
            return Ok(());
        };
        self.writable(&inner)?;
        // Past every generation the table had reached before it was put
        // back, so the next open finds it current.
        let mut next = inner.s.clone();
        next.generation = next.generation.max(seen);
        next.pending = None;
        self.persist(&mut inner, next)
    }

    fn fence_closed(&self, id: KeyId) -> Result<bool, KeyError> {
        Ok(self.shown().closed.contains(&id))
    }

    fn release(&self) {
        let mut inner = self.inner();
        if inner.hold == Hold::Serving {
            inner.hold = Hold::Released;
            inner.lock = None;
            // Nothing is appended to either of its files again.
            inner.journal = None;
            inner.ledger_journal = None;
        }
    }

    fn record_sealed_directory(&self, dir: &str) -> Result<(), KeyError> {
        self.change(|s| {
            s.sealed_dirs.insert(dir.to_string());
            s.opt_ins.remove(dir);
            Ok(())
        })
    }

    fn sealed_directories(&self) -> Result<BTreeSet<String>, KeyError> {
        Ok(self.shown().sealed_dirs.clone())
    }

    fn record_opt_in(&self, dir: &str) -> Result<(), KeyError> {
        self.change(|s| {
            s.opt_ins.insert(dir.to_string());
            Ok(())
        })
    }

    fn opt_ins(&self) -> Result<BTreeSet<String>, KeyError> {
        Ok(self.shown().opt_ins.clone())
    }

    fn file(&self) -> Option<&Path> {
        Some(&self.path)
    }

    fn lost(&self, id: KeyId) -> Result<bool, KeyError> {
        if !engram_crypto::is_column_epoch(id.epoch) {
            return Ok(false);
        }
        let s = self.shown();
        // Held in either shape — its namespace's, or its realm's from before
        // a graph's column keys named their namespace — it is not lost.
        if s.rows.contains_key(&id) || s.rows.contains_key(&KeyId::new(id.realm, id.epoch)) {
            return Ok(false);
        }
        Ok(s.lost_untold
            || s.lost
                .get(&id.realm)
                .is_some_and(|ranges| ranges.iter().any(|(above, upto)| id.epoch.0 > *above && id.epoch.0 <= *upto)))
    }

    fn move_key(&self, from: KeyId, to: KeyId, row: KeyRow) -> Result<bool, KeyError> {
        // The look and the move under one hold of the table's lock, in one
        // rewrite of the file: the row, its fence and its closed fence move
        // together or not at all, so no crash leaves the key under its new
        // id without the streams it handed out under the old one.
        let mut inner = self.inner();
        self.writable(&inner)?;
        let mut next = inner.s.clone();
        let State {
            rows,
            fences,
            closed,
            shreds,
            doomed,
            ..
        } = &mut next;
        if !engram_crypto::move_key_in(rows, fences, Some(closed), shreds, doomed, from, to, row)? {
            return Ok(false);
        }
        self.persist(&mut inner, next)?;
        counted!("keytable.keys moved to another identity");
        Ok(true)
    }
}

#[cfg(test)]
#[allow(clippy::disallowed_methods)]
mod tests {
    //! A write's stall, which only this module can make: the key table's
    //! lock held for as long as the test says, as a durable write on a busy
    //! data volume holds it. And a directory sync's failure, which no test
    //! outside the crate can make where the sync does nothing (Windows).

    use super::*;
    use std::sync::{Arc, mpsc};
    use std::time::{Duration, Instant};

    /// The write the next one to reach it waits in, between its file's write
    /// and its publication, until the test lets it go.
    static STALL: Mutex<Option<mpsc::Receiver<()>>> = Mutex::new(None);

    /// Whether the next write to reach the hook unwinds there, as a write
    /// that panics does, between its file's write and its publication.
    static UNWIND: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

    /// Held for the whole of EVERY test of this module that writes a key
    /// table, whether it arms [`STALL`] or [`UNWIND`] or not: both are the
    /// module's, every write looks at them, and a write of a test that did
    /// not hold this took the stall another had armed for its own, which
    /// then ran through unheld (ledger L-2302: a gate's one failure, ten
    /// seconds into a module that takes a fifteenth of one).
    static ONE_STALL_AT_A_TIME: Mutex<()> = Mutex::new(());

    /// Called by every write: unwinds it when [`UNWIND`] is armed, and holds
    /// it while [`STALL`] is — the unwind looked at first, so a write held
    /// already is let go without it.
    pub(super) fn stall_a_write() {
        if UNWIND.swap(false, std::sync::atomic::Ordering::SeqCst) {
            panic!("a write of the key table that unwinds");
        }
        let armed = STALL.lock().unwrap_or_else(|e| e.into_inner()).take();
        if let Some(released) = armed {
            let _ = released.recv_timeout(Duration::from_secs(10));
        }
    }

    std::thread_local! {
        /// Whether this thread's next directory sync of a key table fails, as
        /// a sync the disk refuses does: the thread's own, so no other test's
        /// write takes it.
        static FAIL_A_DIRECTORY_SYNC: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
    }

    /// Called before every directory sync of a key table and its ledger:
    /// fails it, once, when this thread armed [`FAIL_A_DIRECTORY_SYNC`].
    pub(super) fn directory_sync_fault() -> std::io::Result<()> {
        if FAIL_A_DIRECTORY_SYNC.with(|f| f.replace(false)) {
            return Err(std::io::Error::other("injected: the directory sync failed"));
        }
        Ok(())
    }

    /// Fail this thread's next directory sync of a key table.
    fn fail_the_next_directory_sync() {
        FAIL_A_DIRECTORY_SYNC.with(|f| f.set(true));
    }

    /// How many times `trace` counted `counter`.
    fn times(trace: &engram_observe::Trace, counter: &str) -> u64 {
        trace.counters().get(counter).copied().unwrap_or(0)
    }

    /// Hold the next write of `table` in its stall: once it is held, a
    /// [`mpsc::Sender`] that lets it go.
    fn held_write(table: &Arc<FileKeyTable>, id: KeyId) -> (mpsc::Sender<()>, std::thread::JoinHandle<Result<std::ops::Range<u32>, KeyError>>) {
        let (release, held) = mpsc::channel();
        *STALL.lock().unwrap_or_else(|e| e.into_inner()) = Some(held);
        let writer = {
            let t = Arc::clone(table);
            std::thread::spawn(move || t.reserve_streams(id, 4))
        };
        let deadline = Instant::now() + Duration::from_secs(10);
        while STALL.lock().unwrap_or_else(|e| e.into_inner()).is_some() {
            assert!(Instant::now() < deadline, "the write never began");
            std::thread::yield_now();
        }
        (release, writer)
    }

    /// Wait until `n` reservations are waiting on the write in progress.
    fn until_waiting(table: &FileKeyTable, n: usize) {
        let deadline = Instant::now() + Duration::from_secs(10);
        while table.reserving().waiting.len() < n {
            assert!(Instant::now() < deadline, "{n} reservations never waited on the write in progress");
            std::thread::sleep(Duration::from_millis(1));
        }
    }

    /// A read of the key table waits on no write in progress (the P-keyring
    /// follow-up): a write holds the table's lock across its whole durable
    /// write — over a witnessed table, a synced write on the data volume
    /// too, which waits seconds behind writeback there — and every read took
    /// the same lock, so every key-cache miss, every sealer's current
    /// generation and every listing waited on the flush.
    #[test]
    fn a_read_of_the_key_table_waits_on_no_write_in_progress() {
        let _one = ONE_STALL_AT_A_TIME.lock().unwrap_or_else(|e| e.into_inner());
        let d = std::env::temp_dir().join(format!("engram-kt-unit-stall-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).expect("dir");
        let table = Arc::new(FileKeyTable::open(&d.join("keys.tbl")).expect("open"));
        let id = KeyId::new(Realm(3), KeyEpoch(1));
        table.reserve_streams(id, 4).expect("a first write");
        let (release, held) = mpsc::channel();
        *STALL.lock().unwrap_or_else(|e| e.into_inner()) = Some(held);
        let writer = {
            let t = Arc::clone(&table);
            std::thread::spawn(move || t.reserve_streams(id, 4))
        };
        let deadline = Instant::now() + Duration::from_secs(10);
        while STALL.lock().unwrap_or_else(|e| e.into_inner()).is_some() {
            assert!(Instant::now() < deadline, "the write never began");
            std::thread::yield_now();
        }
        let (told, read) = mpsc::channel();
        {
            let t = Arc::clone(&table);
            std::thread::spawn(move || {
                let _ = told.send(t.realms().map(|r| r.len()));
            });
        }
        let answered = read.recv_timeout(Duration::from_secs(3));
        let _ = release.send(());
        assert_eq!(writer.join().expect("the writer").expect("the write"), 4..8);
        assert!(answered.is_ok(), "a read of the key table waited on a write in progress: {answered:?}");
        drop(table);
        let _ = std::fs::remove_dir_all(&d);
    }

    /// Reservations of nonce streams that wait on a write in progress are
    /// written together, as one change of the table, once it is done (L-1534):
    /// each was a durable write of its own — over a witnessed table the
    /// witness's synced write on the data volume too — and each held the
    /// table's writer for the whole of it, so eight keys reserving at once
    /// waited about seven reservations each, and eight sealing threads sealed
    /// no faster than one. Seven reservations of seven keys, made while an
    /// eighth's write is held, are counted by the generations the table moves.
    #[test]
    fn reservations_waiting_on_a_write_are_written_together() {
        let _one = ONE_STALL_AT_A_TIME.lock().unwrap_or_else(|e| e.into_inner());
        const WAITING: u32 = 7;
        let d = std::env::temp_dir().join(format!("engram-kt-unit-group-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).expect("dir");
        let table = Arc::new(FileKeyTable::open(&d.join("keys.tbl")).expect("open"));
        let key = |n: u32| KeyId::new(Realm(3 + n), KeyEpoch(1));
        table.reserve_streams(key(0), 4).expect("a first write");
        let before = table.shown().generation;
        let (release, first) = held_write(&table, key(0));
        let waiting: Vec<_> = (1..=WAITING)
            .map(|n| {
                let t = Arc::clone(&table);
                std::thread::spawn(move || t.reserve_streams(key(n), 4))
            })
            .collect();
        // Every one of them waiting on the held write before it is let go.
        until_waiting(&table, WAITING as usize);
        let _ = release.send(());
        assert_eq!(first.join().expect("the first").expect("its block"), 4..8);
        for (n, w) in waiting.into_iter().enumerate() {
            assert_eq!(w.join().expect("a reserver").expect("its block"), 0..4, "key {}'s block", n + 1);
        }
        // The first's write, and one for all those that waited on it.
        let writes = table.shown().generation - before;
        assert_eq!(
            writes,
            2,
            "{} reservations, {WAITING} of them waiting on the first's write, took {writes} writes of the table: \
             the ones that waited were not written together",
            WAITING + 1
        );
        drop(table);
        let _ = std::fs::remove_dir_all(&d);
    }

    /// A group of reservations whose write fails hands every one of them the
    /// failure, never a block (the review of L-1534): a member handed a block
    /// of a write that did not finish would seal on streams not durably
    /// reserved, and hand them out again after a restart. Here the witness
    /// cannot be written — its data directory gone, as a volume that fails
    /// goes — while seven reservations wait on a held write. The table's
    /// rename was made before the witness failed, so the fences moved: a
    /// reservation once the witness can be written again gets streams past
    /// them.
    #[test]
    fn a_group_of_reservations_whose_write_fails_hands_each_the_failure() {
        let _one = ONE_STALL_AT_A_TIME.lock().unwrap_or_else(|e| e.into_inner());
        const WAITING: u32 = 7;
        let d = std::env::temp_dir().join(format!("engram-kt-unit-group-fails-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        let data = d.join("data");
        std::fs::create_dir_all(&data).expect("dir");
        let table = Arc::new(FileKeyTable::open(&d.join("keys.tbl")).expect("open"));
        let mac: WitnessMac = Arc::new(|body: &[u8]| {
            let mut tag = [0u8; 32];
            for (i, b) in body.iter().enumerate() {
                tag[i % 32] ^= b;
            }
            tag
        });
        table.witness(&data.join("witness"), mac).expect("witnessed");
        let key = |n: u32| KeyId::new(Realm(3 + n), KeyEpoch(1));
        let (release, first) = held_write(&table, key(0));
        let waiting: Vec<_> = (1..=WAITING)
            .map(|n| {
                let t = Arc::clone(&table);
                std::thread::spawn(move || t.reserve_streams(key(n), 4))
            })
            .collect();
        until_waiting(&table, WAITING as usize);
        std::fs::remove_dir_all(&data).expect("the witness's directory goes");
        let _ = release.send(());
        let first = first.join().expect("the first");
        assert!(first.is_err(), "the held write's witness failed, and it handed out {first:?}");
        for (n, w) in waiting.into_iter().enumerate() {
            let got = w.join().expect("a reserver");
            assert!(
                got.as_ref().is_err_and(|e| e.to_string().contains("witness")),
                "key {}: a reservation written in a group whose witness could not be written got {got:?}, not the failure",
                n + 1
            );
        }
        std::fs::create_dir_all(&data).expect("the volume back");
        for n in 0..=WAITING {
            let block = table.reserve_streams(key(n), 4).expect("a reservation once the witness is written again");
            assert!(block.start >= 4, "key {n}: streams {block:?} are behind the fence the failed write moved on disk");
        }
        drop(table);
        let _ = std::fs::remove_dir_all(&d);
    }

    /// A group's writer that unwinds mid-write hands every other member a
    /// refusal as it goes (the review of L-1534): the waiting reservations
    /// wait for the writer to hand them what they got, and one that never
    /// did would leave them waiting for good. Seven reservations wait on a
    /// held write; the next write, the one that writes them together,
    /// unwinds. The six members that did not write it are each refused,
    /// naming the write that did not finish, and none waits; nothing was
    /// written, and the next reservations are served.
    #[test]
    fn a_group_whose_writer_unwinds_refuses_every_other_member() {
        let _one = ONE_STALL_AT_A_TIME.lock().unwrap_or_else(|e| e.into_inner());
        const WAITING: u32 = 7;
        let d = std::env::temp_dir().join(format!("engram-kt-unit-group-unwinds-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).expect("dir");
        let table = Arc::new(FileKeyTable::open(&d.join("keys.tbl")).expect("open"));
        let key = |n: u32| KeyId::new(Realm(3 + n), KeyEpoch(1));
        let (release, first) = held_write(&table, key(0));
        let (told, answers) = mpsc::channel();
        let waiting: Vec<_> = (1..=WAITING)
            .map(|n| {
                let (t, told) = (Arc::clone(&table), told.clone());
                std::thread::spawn(move || {
                    let got = t.reserve_streams(key(n), 4);
                    let _ = told.send((n, got));
                })
            })
            .collect();
        drop(told);
        until_waiting(&table, WAITING as usize);
        // The held write is past the hook: the next write, the group's,
        // unwinds there.
        UNWIND.store(true, std::sync::atomic::Ordering::SeqCst);
        let _ = release.send(());
        assert_eq!(first.join().expect("the first").expect("its block"), 0..4);
        let mut refused = 0;
        for _ in 0..WAITING - 1 {
            let (n, got) = answers
                .recv_timeout(Duration::from_secs(10))
                .expect("a member of a group whose writer unwound was left waiting");
            assert!(
                got.as_ref().is_err_and(|e| e.to_string().contains("did not finish")),
                "key {n}: a member of a group whose writer unwound got {got:?}"
            );
            refused += 1;
        }
        let unwound = waiting.into_iter().map(std::thread::JoinHandle::join).filter(Result::is_err).count();
        assert_eq!((refused, unwound), (WAITING - 1, 1), "one writer unwound, and every other member was refused");
        assert!(!UNWIND.load(std::sync::atomic::Ordering::SeqCst), "the fixture: no write unwound");
        for n in 1..=WAITING {
            assert_eq!(table.reserve_streams(key(n), 4).expect("served after the unwind"), 0..4, "key {n}");
        }
        drop(table);
        let _ = std::fs::remove_dir_all(&d);
    }

    /// A reservation or a key's making after a change written whole whose
    /// directory sync failed is written whole too, its directory synced
    /// before it returns — never appended (L-1956). The change's renames were
    /// made and its error returned, but on Linux a power loss undoes a rename
    /// until a directory sync makes it durable, and the directory then names
    /// the previous table and ledger again. A change appended to the renamed
    /// table and acknowledged goes with it: a reservation's streams handed
    /// out again, or a key made and sealed under and then lost, which the
    /// witness fences as a restore. Written whole, its own directory sync
    /// makes both renames durable, and the change after it is appended again.
    #[test]
    fn a_change_after_a_failed_directory_sync_is_written_whole_not_appended() {
        // A write here would take a stall another test of the module arms.
        let _one = ONE_STALL_AT_A_TIME.lock().unwrap_or_else(|e| e.into_inner());
        let d = std::env::temp_dir().join(format!("engram-kt-unit-dir-sync-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).expect("dir");
        let path = d.join("keys.tbl");
        let id = KeyId::new(Realm(3), KeyEpoch(1));
        let made = KeyId::new(Realm(4), KeyEpoch(1));
        let row = KeyRow::Live {
            wrapped: engram_crypto::WrappedKey { custodian: "keystore".into(), root_epoch: 1, bytes: vec![7; 60] },
            created_at_ms: 5,
        };
        // A change written whole whose directory sync fails: a directory
        // recorded, its renames made, the sync refused.
        let failed_sync = |table: &FileKeyTable, dir: &str| {
            fail_the_next_directory_sync();
            let failed = table.record_sealed_directory(dir);
            assert!(
                failed.as_ref().is_err_and(|e| e.to_string().contains("sync the key table's directory")),
                "the fixture: a change written whole whose directory sync failed returned {failed:?}"
            );
        };
        let written_whole = |trace: &engram_observe::Trace, what: &str| {
            let (appended, synced) = (times(trace, "keytable.changes appended"), times(trace, "log.parent directory synced"));
            assert!(
                appended == 0 && synced > 0,
                "{what} after a change written whole whose directory sync failed was appended to the renamed \
                 table, which no directory sync has made durable, and acknowledged: {appended} appended, \
                 {synced} directory syncs"
            );
        };
        {
            let table = FileKeyTable::open(&path).expect("open");
            assert_eq!(table.reserve_streams(id, 4).expect("a first reservation"), 0..4);
            failed_sync(&table, "/srv/engram/data");
            let (block, trace) = engram_observe::with_trace(|| table.reserve_streams(id, 4));
            assert_eq!(block.expect("a reservation after the failed directory sync"), 4..8);
            written_whole(&trace, "a reservation");
            failed_sync(&table, "/srv/engram/more");
            let (put, trace) = engram_observe::with_trace(|| table.put_new(made, row.clone()));
            assert!(put.expect("a key's making after the failed directory sync"), "the fixture: the key was there already");
            written_whole(&trace, "a key's making");
            // Once a directory sync has made the rename durable, appended again.
            let (block, trace) = engram_observe::with_trace(|| table.reserve_streams(id, 4));
            assert_eq!(block.expect("a reservation"), 8..12);
            assert_eq!(times(&trace, "keytable.changes appended"), 1, "a change after one whose directory sync succeeded was not appended");
        }
        let table = FileKeyTable::open(&path).expect("reopen");
        assert_eq!(table.get(made).expect("get"), Some(row), "the key made after the failed directory sync");
        assert_eq!(table.reserve_streams(id, 4).expect("a reservation after the reopen"), 12..16, "streams were handed out again");
        drop(table);
        let _ = std::fs::remove_dir_all(&d);
    }

    /// A ledger written whole by a change appended to the table — here as the
    /// ledger is when it was removed from under the table — whose directory
    /// sync fails is written whole again by the next change, never appended
    /// to (L-1956): its rename is not durable until a directory sync
    /// succeeds, and a change appended to it and acknowledged goes with it.
    #[test]
    fn a_ledger_whose_directory_sync_failed_is_written_whole_again_not_appended_to() {
        // A write here would take a stall another test of the module arms.
        let _one = ONE_STALL_AT_A_TIME.lock().unwrap_or_else(|e| e.into_inner());
        let d = std::env::temp_dir().join(format!("engram-kt-unit-ledger-sync-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).expect("dir");
        let path = d.join("keys.tbl");
        let id = KeyId::new(Realm(3), KeyEpoch(1));
        {
            let table = FileKeyTable::open(&path).expect("open");
            assert_eq!(table.reserve_streams(id, 4).expect("a first reservation"), 0..4);
            std::fs::remove_file(beside(&path, ".ledger")).expect("the ledger removed");
            fail_the_next_directory_sync();
            let (failed, trace) = engram_observe::with_trace(|| table.reserve_streams(id, 4));
            assert!(
                failed.as_ref().is_err_and(|e| e.to_string().contains("sync the key table's directory")),
                "the fixture: a reservation whose ledger was written whole and its directory sync failed returned {failed:?}"
            );
            assert_eq!(times(&trace, "keytable.changes appended"), 1, "the fixture: the reservation was appended to the table");
            // The table's frame is on disk, so the fence moved with it.
            let (block, trace) = engram_observe::with_trace(|| table.reserve_streams(id, 4));
            assert_eq!(block.expect("a reservation after the failed directory sync"), 8..12);
            let (appended, synced) = (times(&trace, "keytable.appended changes synced"), times(&trace, "log.parent directory synced"));
            assert!(
                appended == 1 && synced > 0,
                "a reservation after the ledger's rewrite whose directory sync failed was appended to the renamed \
                 ledger, which no directory sync has made durable, and acknowledged: {appended} appended syncs, \
                 {synced} directory syncs"
            );
        }
        let table = FileKeyTable::open(&path).expect("reopen");
        assert!(!table.restored(), "a table and ledger written in order were taken for a restore");
        assert_eq!(table.reserve_streams(id, 4).expect("a reservation after the reopen"), 12..16, "streams were handed out again");
        drop(table);
        let _ = std::fs::remove_dir_all(&d);
    }

    /// An open with nothing to write whose directory sync fails arms neither
    /// the table nor its ledger for appending (L-1956). The process that
    /// renamed them may have stopped before its directory sync, so on Linux a
    /// power loss can still undo either rename, and a change appended to the
    /// renamed file and acknowledged goes with it. So the change after that
    /// open is written whole, its own directory sync making both renames
    /// durable, and the change after it is appended again.
    #[test]
    fn a_change_after_an_open_whose_directory_sync_failed_is_written_whole_not_appended() {
        // A write here would take a stall another test of the module arms.
        let _one = ONE_STALL_AT_A_TIME.lock().unwrap_or_else(|e| e.into_inner());
        let d = std::env::temp_dir().join(format!("engram-kt-unit-open-sync-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).expect("dir");
        let path = d.join("keys.tbl");
        let id = KeyId::new(Realm(3), KeyEpoch(1));
        // Written whole and closed, nothing appended to either file: the
        // reopen has nothing to write, so the one directory sync it makes is
        // its own.
        drop(FileKeyTable::open(&path).expect("open"));
        {
            fail_the_next_directory_sync();
            let table = FileKeyTable::open(&path).expect("an open whose directory sync failed");
            assert!(
                !FAIL_A_DIRECTORY_SYNC.with(std::cell::Cell::get),
                "the fixture: the open made no directory sync, so none failed"
            );
            let (block, trace) = engram_observe::with_trace(|| table.reserve_streams(id, 4));
            assert_eq!(block.expect("a reservation after the open"), 0..4);
            let (appended, synced) = (times(&trace, "keytable.changes appended"), times(&trace, "log.parent directory synced"));
            assert!(
                appended == 0 && synced > 0,
                "a reservation after an open whose directory sync failed was appended to the table, whose \
                 rename no directory sync has made durable, and acknowledged: {appended} appended, \
                 {synced} directory syncs"
            );
            // Once a directory sync has made the renames durable, appended again.
            let (block, trace) = engram_observe::with_trace(|| table.reserve_streams(id, 4));
            assert_eq!(block.expect("a reservation"), 4..8);
            assert_eq!(times(&trace, "keytable.changes appended"), 1, "a change after one whose directory sync succeeded was not appended");
        }
        let table = FileKeyTable::open(&path).expect("reopen");
        assert!(!table.restored(), "a table and ledger written in order were taken for a restore");
        assert_eq!(table.reserve_streams(id, 4).expect("a reservation after the reopen"), 8..12, "streams were handed out again");
        drop(table);
        let _ = std::fs::remove_dir_all(&d);
    }
    /// A TABLE'S LOCK IS GIVEN BACK WHEN ITS HOLDER LETS GO OF IT, WHATEVER
    /// COPY OF ITS DESCRIPTOR IS STILL OPEN (ledger L-2275). A child process
    /// holds a copy of every descriptor of its parent from its fork until its
    /// exec; the copy made here stands for it. With the lock given back only
    /// by the file's close, the table dropped was still held while the copy
    /// was open, and the open after it was refused as held by another
    /// process.
    #[test]
    fn a_tables_lock_is_given_back_while_a_copy_of_its_descriptor_is_open() {
        // Its writes would take a stall or an unwind another test of the
        // module arms.
        let _one = ONE_STALL_AT_A_TIME.lock().unwrap_or_else(|e| e.into_inner());
        let d = std::env::temp_dir().join(format!("engram-kt-unit-lock-copy-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).expect("dir");
        let path = d.join("keys.tbl");
        let id = KeyId::new(Realm(3), KeyEpoch(1));
        let copy_of = |t: &FileKeyTable| t.inner().lock.as_ref().expect("the lock is held").0.try_clone().expect("a copy");

        // Dropped.
        let table = FileKeyTable::open(&path).expect("open");
        assert_eq!(table.reserve_streams(id, 4).expect("a first write"), 0..4);
        let copy = copy_of(&table);
        drop(table);
        let table = FileKeyTable::open(&path).expect("the table opens again while a copy of its lock's descriptor is open");
        assert_eq!(table.reserve_streams(id, 4).expect("and serves"), 4..8, "the same table");

        // Held, it still refuses a second opener, copy or no copy.
        let refused = FileKeyTable::open(&path).err().expect("a second opener of a table that is held was let in");
        assert!(format!("{refused:?}").contains("held by another process"), "{refused:?}");

        // Released.
        let second = copy_of(&table);
        table.release();
        let after = FileKeyTable::open(&path).expect("a released table opens again while a copy of its lock's descriptor is open");
        assert_eq!(after.reserve_streams(id, 4).expect("and serves"), 8..12);
        drop((after, table, copy, second));
        let _ = std::fs::remove_dir_all(&d);
    }
}
