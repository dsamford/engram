//! The key table's file and its ledger's, as a boot reads them, driven by
//! one input, and what the reading must keep whatever the input is
//! (remediation plan V3, the key table's rows, shreds and doomed keys of
//! M18, M19 and NEW-8):
//!
//! - refused or opened, never a panic;
//! - a realm reads as shredding only from a shred record — the table's or
//!   its ledger's — and one the ledger re-applies reads as begun, never
//!   complete; a shred the table records reads as it records it;
//! - every key the ledger records destroyed reads destroyed, whatever the
//!   table says, and no key reads live that the table does not hold live;
//! - what opens is written back by the table's own encoder, at the open of a
//!   server, as a table and a ledger that read back the same — save a table
//!   at the last generation a table reaches, which is read and never written
//!   again: a server's open that must write it is refused by name.
//!
//! Test code only, shared so that the fuzzer and the regression suite check
//! one rule: the `key_table_decode` fuzz target includes this file by path,
//! and `fuzz_seeds.rs` replays the committed seeds through it. It answers
//! `Err` naming the rule an input broke; a panic in a decoder is a broken
//! rule too.
//!
//! # The input
//!
//! A big-endian `u16` length, then the table's bytes, then the ledger's
//! ([`frame`]); no ledger file when nothing follows the table. An input too
//! short to hold the length is the table alone.

#![allow(dead_code)]

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::OnceLock;

use engram_crypto::{KeyId, KeyRow, KeyTable, ShredRecord};
use engram_key::Realm;
use engram_keystore::FileKeyTable;

/// The table's file name, and its ledger's beside it.
pub const TABLE: &str = "keystore.table";
/// The ledger's.
pub const LEDGER: &str = "keystore.table.ledger";

/// What the target made of its input.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct Outcome {
    /// The table, with its ledger when it has one, opened.
    pub opened: bool,
}

/// An input: `table`'s length, `table`, then `ledger` when there is one.
pub fn frame(table: &[u8], ledger: Option<&[u8]>) -> Vec<u8> {
    let len = u16::try_from(table.len()).expect("a table this short");
    [&len.to_be_bytes()[..], table, ledger.unwrap_or_default()].concat()
}

/// The table's bytes and the ledger's, from an input.
fn unframe(data: &[u8]) -> (&[u8], Option<&[u8]>) {
    let Some((len, rest)) = data.split_first_chunk::<2>() else {
        return (data, None);
    };
    let at = usize::from(u16::from_be_bytes(*len)).min(rest.len());
    let (table, ledger) = rest.split_at(at);
    (table, (!ledger.is_empty()).then_some(ledger))
}

/// A directory of its own for one call, removed after it.
struct Scratch(PathBuf);

impl Scratch {
    fn new() -> Scratch {
        static N: AtomicU64 = AtomicU64::new(0);
        let dir = std::env::temp_dir().join(format!(
            "engram-fuzz-keytable-{}-{}",
            std::process::id(),
            N.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("a scratch directory");
        Scratch(dir)
    }

    /// `table`, and `ledger` beside it, in a directory of their own: the
    /// table's path.
    fn holding(&self, tag: &str, table: &[u8], ledger: Option<&[u8]>) -> Result<PathBuf, String> {
        let dir = self.0.join(tag);
        std::fs::create_dir_all(&dir).map_err(|e| format!("a directory: {e}"))?;
        let path = dir.join(TABLE);
        std::fs::write(&path, table).map_err(|e| format!("write the table: {e}"))?;
        if let Some(ledger) = ledger {
            std::fs::write(dir.join(LEDGER), ledger).map_err(|e| format!("write the ledger: {e}"))?;
        }
        Ok(path)
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// What a table answers, through the `KeyTable` a key ring reads it by.
#[derive(Debug, PartialEq, Eq)]
struct Read {
    rows: BTreeMap<KeyId, KeyRow>,
    shreds: BTreeMap<Realm, ShredRecord>,
    pending: BTreeSet<KeyId>,
    dirs: BTreeSet<String>,
}

fn read(t: &FileKeyTable) -> Result<Read, String> {
    let e = |e: engram_crypto::KeyError| format!("an opened table refused a read: {e}");
    let mut rows = BTreeMap::new();
    for realm in t.realms().map_err(e)? {
        for id in t.keys(realm).map_err(e)? {
            let row = t.get(id).map_err(e)?.ok_or_else(|| format!("{id} is listed and has no row"))?;
            rows.insert(id, row);
        }
    }
    Ok(Read {
        rows,
        shreds: t.shreds().map_err(e)?,
        pending: t.pending_destroys().map_err(e)?.into_iter().collect(),
        dirs: t.sealed_directories().map_err(e)?,
    })
}

/// The bytes of an empty table, as this build writes one: what a ledger
/// read on its own is read beside.
fn empty_table() -> &'static [u8] {
    static EMPTY: OnceLock<Vec<u8>> = OnceLock::new();
    EMPTY.get_or_init(|| {
        let dir = Scratch::new();
        let path = dir.0.join(TABLE);
        drop(FileKeyTable::open(&path).expect("an empty table"));
        std::fs::read(&path).expect("read it")
    })
}

/// Opened read-only, as a backup is verified and a table another process
/// serves is read; `None` when it is refused.
fn open_read_only(path: &Path) -> Option<Read> {
    FileKeyTable::open_read_only(path).ok().map(|t| read(&t)).transpose().ok().flatten()
}

/// The input is a table and perhaps its ledger ([`frame`]). See the module
/// documentation for what must hold.
pub fn key_table_decode(data: &[u8]) -> Result<Outcome, String> {
    let (table, ledger) = unframe(data);
    let dir = Scratch::new();
    let both = dir.holding("both", table, ledger)?;
    let Some(read_both) = FileKeyTable::open_read_only(&both).ok() else {
        return Ok(Outcome::default());
    };
    let both_read = read(&read_both)?;
    drop(read_both);
    let alone = open_read_only(&dir.holding("alone", table, None)?)
        .ok_or("a table that opened beside its ledger was refused on its own")?;
    let ledger_read = match ledger {
        Some(ledger) => Some(
            open_read_only(&dir.holding("ledger", empty_table(), Some(ledger))?)
                .ok_or("a ledger a table opened beside was refused beside an empty table")?,
        ),
        None => None,
    };
    // A realm reads as shredding only from a shred record: the table's, as
    // the table records it, or the ledger's, as begun.
    for (realm, record) in &both_read.shreds {
        match (alone.shreds.get(realm), ledger_read.as_ref().and_then(|l| l.shreds.get(realm))) {
            (Some(own), _) if own != record => {
                return Err(format!("{realm:?}'s shred reads as {record:?} where the table records {own:?}"));
            }
            (Some(_), _) => {}
            (None, Some(_)) if record.complete => {
                return Err(format!("{realm:?}'s shred, which only its ledger records, reads as complete"));
            }
            (None, Some(from)) if from.begun_at_ms != record.begun_at_ms => {
                return Err(format!("{realm:?}'s shred reads as begun at another time than its ledger records"));
            }
            (None, Some(_)) => {}
            (None, None) => return Err(format!("{realm:?} reads as shredding, and no shred record names it")),
        }
    }
    for realm in alone.shreds.keys() {
        if !both_read.shreds.contains_key(realm) {
            return Err(format!("the ledger took away {realm:?}'s shred, which the table records"));
        }
    }
    // A tombstone the ledger records is never lost, and the ledger makes no
    // key live.
    if let Some(l) = &ledger_read {
        for (id, row) in &l.rows {
            if matches!(row, KeyRow::Destroyed { .. }) && !matches!(both_read.rows.get(id), Some(KeyRow::Destroyed { .. })) {
                return Err(format!("{id}, which the ledger records destroyed, reads as {:?}", both_read.rows.get(id)));
            }
        }
    }
    for (id, row) in &both_read.rows {
        if matches!(row, KeyRow::Live { .. }) && alone.rows.get(id) != Some(row) {
            return Err(format!("{id} reads live where the table does not hold it live"));
        }
    }
    // Written back by the table's own encoder: a server's open writes a
    // table read without its ledger afresh, and a ledger beside it.
    for (tag, ledger, want) in [("rewritten-alone", None, &alone), ("rewritten-both", ledger, &both_read)] {
        let path = dir.holding(tag, table, ledger)?;
        let served = match FileKeyTable::open(&path) {
            Ok(served) => served,
            // Its next rewrite would be numbered past any a table reaches.
            Err(e) if e.to_string().contains("the last generation a key table reaches") => continue,
            Err(e) => return Err(format!("a table that opens read-only was refused to serve: {e}")),
        };
        let at_open = read(&served)?;
        drop(served);
        let again = open_read_only(&path).ok_or("a table a server's open wrote back was refused")?;
        if &at_open != want || &again != want {
            return Err(format!("{tag}: a table written back by a server's open reads as another"));
        }
    }
    Ok(Outcome { opened: true })
}
