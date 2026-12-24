//! Carrying a paged directory's range-index sidecars across a full
//! compaction (ledger L-2131).
//!
//! # Why
//!
//! A range-index sidecar names the sealed set of its graph it was written
//! over ([`Store::sealed_set_id_within`]), and a start adopts it only while
//! that is the graph's set still (remediation plan M39). A full paged
//! compaction merges every segment into one file, so it moves every graph's
//! set: each sidecar was refused at the next start, its index rebuilt cold
//! during the warm, and every one of them written again after each
//! compaction — on a loaded server (2026-11-04) about 500 files, about 3 GB, after
//! each.
//!
//! # Why a carried sidecar is sound
//!
//! A full compaction keeps the newest version of every key it does not drop
//! (`Store::retain_chain`), so a reader of a graph finds over its output what
//! it found over its inputs. A sidecar written over the inputs that may hold
//! a graph's keys therefore describes the set the output leaves just as
//! well, on three conditions, each checked here:
//!
//! - nothing of the graph's was sealed while the merge ran: a segment the
//!   swap carried over that may hold its keys holds rows no sidecar written
//!   over the inputs has;
//! - the compaction dropped none of the graph's rows: a shredded realm's or
//!   a dropped namespace's ([`crate::DroppedRows`]);
//! - no history purge is owed of the graph ([`crate::PurgeScope`]): a
//!   compaction then retires its superseded versions to the purge's cut, and
//!   such a graph's sidecars are refused, as before, rather than carried
//!   across what the purge took. A purge owed of every graph carries none.
//!
//! A sidecar is carried only from the very set the compaction merged, read
//! from the inputs it took under the swap latch, never from a set read
//! before it: a seal between the two would be in the output and missing
//! from the sidecar. The set it is carried to is the one the swap published.
//!
//! # The record
//!
//! [`CARRY_FILE`], beside the segments: for each graph, the sets its
//! sidecars name and the set each is carried to. Sealed graph by graph under
//! the graph's namespace key when the store seals at rest — a writer without
//! the keys could otherwise name a stale sidecar's set as carried to the
//! current one, and have it served — and in the clear otherwise, bound by a
//! hash, as a sidecar in the clear is. A record that does not open carries
//! nothing: its sidecars are refused and rebuilt, the safe direction. A
//! chain of compactions is folded as it is written: a set carried to the one
//! a compaction merges is carried on to its output, and a set no sidecar of
//! the graph names any more is left out, so a graph's record holds at most
//! one set for each sidecar beside it, and one more.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use engram_key::{Namespace, Realm};
use engram_observe::counted;

use crate::segment::SealedSegment;
use crate::{DroppedRows, PurgeScope, SidecarName, Store, at_rest::AtRest};

/// Each graph's carried sets: a set its range-index sidecars name, and the
/// set of its keys a compaction's output carries it to.
pub(crate) type IndexSetCarries = BTreeMap<(Realm, Namespace), BTreeMap<u64, u64>>;

/// The file a paged directory's carried sets live in, beside its segments.
/// It names no graph and ends in no `.idx`, so no sidecar sweep takes it for
/// a sidecar.
pub const CARRY_FILE: &str = "index-sets.carry";

/// The first bytes of a carry record sealed at rest, graph by graph.
const SEALED_CARRY_MAGIC: &[u8; 8] = b"ENGRCRYS";

/// The first bytes of a carry record in the clear, each graph's part bound
/// by [`carry_binding`].
const BOUND_CARRY_MAGIC: &[u8; 8] = b"ENGRCRYN";

/// The domain a graph's part of a record in the clear is bound under.
const CARRY_DOMAIN: &[u8] = b"engram-index-set-carry-v1\0";

/// What a graph's part sealed at rest is bound to besides its namespace
/// key: the file's name.
const CARRY_SEALED_NAME: &[u8] = b"index-sets.carry";

/// The most graphs, and the most sets of one graph, a record is read with:
/// a part claiming more is refused, never allocated for.
const MOST_IN_A_RECORD: u32 = 1 << 20;

/// What a compaction notes of the sidecars beside it before its swap
/// ([`Store::plan_index_carry`]): each graph with a range-index sidecar in
/// the directory, the sets they name, and the identity of the merge's inputs
/// that may hold the graph's keys — `None` where the compaction may not
/// carry them.
pub(crate) struct CarryPlan {
    graphs: BTreeMap<(Realm, Namespace), Planned>,
}

/// One graph's part of a [`CarryPlan`].
struct Planned {
    /// The sets the graph's sidecars name.
    named: BTreeSet<u64>,
    /// The set of the merge's inputs that may hold the graph's keys, or
    /// `None` when a purge is owed of the graph or the compaction drops its
    /// rows.
    from: Option<u64>,
}

/// What binds a graph's part of a record in the clear to its graph: BLAKE3
/// over the domain, the realm, the namespace and the part's sets.
fn carry_binding(realm: Realm, ns: Namespace, plain: &[u8]) -> [u8; 32] {
    let mut h = blake3::Hasher::new();
    h.update(CARRY_DOMAIN);
    h.update(&realm.0.to_le_bytes());
    h.update(&ns.0.to_le_bytes());
    h.update(plain);
    *h.finalize().as_bytes()
}

/// A graph's carried sets as its part of a record holds them: their count,
/// then each set and the set it is carried to.
fn encode_sets(sets: &BTreeMap<u64, u64>) -> Vec<u8> {
    let mut out = Vec::with_capacity(4 + sets.len() * 16);
    out.extend_from_slice(&(sets.len() as u32).to_le_bytes());
    for (from, to) in sets {
        out.extend_from_slice(&from.to_le_bytes());
        out.extend_from_slice(&to.to_le_bytes());
    }
    out
}

/// [`encode_sets`] read back: `None` for a part whose length is not what
/// its count says.
fn decode_sets(plain: &[u8]) -> Option<BTreeMap<u64, u64>> {
    let (n, mut rest) = plain.split_first_chunk::<4>()?;
    let n = u32::from_le_bytes(*n);
    if n > MOST_IN_A_RECORD || rest.len() != n as usize * 16 {
        return None;
    }
    let mut sets = BTreeMap::new();
    while let Some((pair, after)) = rest.split_first_chunk::<16>() {
        let (from, to) = pair.split_at(8);
        sets.insert(
            u64::from_le_bytes(from.try_into().ok()?),
            u64::from_le_bytes(to.try_into().ok()?),
        );
        rest = after;
    }
    Some(sets)
}

/// Read a little-endian `u32` off the front of `bytes`.
fn take_u32(bytes: &mut &[u8]) -> Option<u32> {
    let (n, rest) = bytes.split_first_chunk::<4>()?;
    *bytes = rest;
    Some(u32::from_le_bytes(*n))
}

/// The carried sets [`CARRY_FILE`] in `dir` holds, each graph's part opened
/// under its namespace key when the store seals at rest (`at_rest`) and
/// checked against its binding when it does not. A part that does not open
/// or verify is left out, and so is a whole file of the other kind: in a
/// store that seals, a record in the clear is one a writer without the keys
/// could have written, and it is refused and removed.
pub(crate) fn load(dir: &std::path::Path, at_rest: Option<&AtRest>) -> IndexSetCarries {
    let path = dir.join(CARRY_FILE);
    let Ok(bytes) = std::fs::read(&path) else {
        return IndexSetCarries::new();
    };
    let sealed = match (bytes.get(..8), at_rest.is_some()) {
        (Some(m), true) if m == SEALED_CARRY_MAGIC.as_slice() => true,
        (Some(m), false) if m == BOUND_CARRY_MAGIC.as_slice() => false,
        (_, true) => {
            counted!("store.range index set carries in the clear refused by a store that seals");
            let _ = std::fs::remove_file(&path);
            return IndexSetCarries::new();
        }
        (_, false) => {
            counted!("store.range index set carries refused: not a record this store reads");
            return IndexSetCarries::new();
        }
    };
    let mut rest = &bytes[8..];
    let mut out = IndexSetCarries::new();
    let Some(graphs) = take_u32(&mut rest).filter(|n| *n <= MOST_IN_A_RECORD) else {
        counted!("store.range index set carries refused: not a record this store reads");
        return out;
    };
    for _ in 0..graphs {
        let (Some(realm), Some(ns), Some(len)) = (take_u32(&mut rest), take_u32(&mut rest), take_u32(&mut rest)) else {
            counted!("store.range index set carries refused: not a record this store reads");
            return IndexSetCarries::new();
        };
        let Some((body, after)) = rest.split_at_checked(len as usize) else {
            counted!("store.range index set carries refused: not a record this store reads");
            return IndexSetCarries::new();
        };
        rest = after;
        let (realm, ns) = (Realm(realm), Namespace(ns));
        let plain = if sealed {
            match at_rest.map(|ar| ar.open_sidecar(realm, ns, CARRY_SEALED_NAME, body)) {
                Some(Ok(Some(p))) => Some(p),
                // Its realm shredded or its namespace dropped: nothing of it
                // is carried, and the next compaction writes it no part.
                _ => None,
            }
        } else {
            body.split_at_checked(32)
                .filter(|(binding, plain)| *binding == carry_binding(realm, ns, plain).as_slice())
                .map(|(_, plain)| plain.to_vec())
        };
        match plain.as_deref().and_then(decode_sets) {
            Some(sets) => {
                out.insert((realm, ns), sets);
            }
            None => counted!("store.range index set carries of a graph not adopted"),
        }
    }
    if !out.is_empty() {
        counted!("store.range index set carries loaded");
    }
    out
}

impl DroppedRows {
    /// Whether this compaction drops rows of the graph `(realm, ns)`: its
    /// realm shredded, or its namespace dropped.
    pub(crate) fn takes_graph(&self, realm: Realm, ns: Namespace) -> bool {
        self.realms.contains(&realm) || self.namespaces.contains(&(realm, ns))
    }
}

impl Store {
    /// The set a range-index sidecar of the graph `(realm, ns)` written over
    /// `set` is carried to by the compactions since ([`CARRY_FILE`]), or
    /// `set` when none carried it: what a reader holds the graph's sealed set
    /// to before it serves the sidecar's index, and what a persist asks to
    /// tell a file still current from one the graph's set has moved past.
    pub fn carried_index_set(&self, realm: Realm, ns: Namespace, set: u64) -> u64 {
        self.inner
            .index_set_carries
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .get(&(realm, ns))
            .and_then(|sets| sets.get(&set))
            .copied()
            .unwrap_or(set)
    }

    /// Install `carries`, read from `dir` at its open.
    pub(crate) fn install_index_set_carries(&self, carries: IndexSetCarries) {
        *self.inner.index_set_carries.write().unwrap_or_else(|e| e.into_inner()) = carries;
    }

    /// What a full compaction of `old` notes before it swaps
    /// ([`CarryPlan`]): every graph with a range-index sidecar in `dir`, the
    /// sets its sidecars name, and, unless the compaction drops rows of the
    /// graph's (`dropped`) or a purge is owed of it (`purged`), the identity
    /// of the inputs that may hold its keys, judged as
    /// [`Store::sealed_set_id_within`] judges them.
    pub(crate) fn plan_index_carry(
        &self,
        dir: &std::path::Path,
        old: &[Arc<SealedSegment>],
        dropped: &DroppedRows,
        purged: &PurgeScope,
    ) -> CarryPlan {
        let mut graphs: BTreeMap<(Realm, Namespace), Planned> = BTreeMap::new();
        if let Ok(rd) = std::fs::read_dir(dir) {
            for entry in rd.flatten() {
                let path = entry.path();
                let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
                    continue;
                };
                let (realm, ns) = match crate::parse_index_sidecar_name(name) {
                    SidecarName::Coordinate(realm, ns, _) | SidecarName::Scoped(realm, ns, _, _) => (realm, ns),
                    SidecarName::Legacy | SidecarName::NotASidecar => continue,
                };
                let planned = graphs.entry((realm, ns)).or_insert_with(|| Planned {
                    named: BTreeSet::new(),
                    from: None,
                });
                if let Some(set) = crate::sidecar_set_of(&path) {
                    planned.named.insert(set);
                }
            }
        }
        for (&(realm, ns), planned) in &mut graphs {
            if purged.takes(realm, ns) || dropped.takes_graph(realm, ns) {
                continue;
            }
            let (lo, hi) = crate::namespace_span(realm, ns);
            planned.from = Some(Self::set_id_of(old.iter().filter(|s| s.may_hold_in(&lo, hi.as_deref())).collect()));
        }
        CarryPlan { graphs }
    }

    /// Carry each graph's range-index sidecars that `plan` found across the
    /// compaction whose swap published `now`, holding `carried`, the segments
    /// sealed while it merged: where the inputs held the graph's keys as
    /// [`CarryPlan`] read them, nothing of it was sealed meanwhile, and the
    /// compaction moved its set, a sidecar named for the merged set — or for
    /// one carried to it — is carried to the set `now` holds of it. Written
    /// to [`CARRY_FILE`] in `dir`, then installed: a record that could not be
    /// written installs nothing, so the graph's persist writes its sidecars
    /// again, as before, and the next start adopts them.
    pub(crate) fn carry_index_sets(
        &self,
        dir: &std::path::Path,
        plan: CarryPlan,
        now: &[Arc<SealedSegment>],
        carried: &[Arc<SealedSegment>],
    ) {
        let prior = self.inner.index_set_carries.read().unwrap_or_else(|e| e.into_inner()).clone();
        let mut next = IndexSetCarries::new();
        let mut moved = 0u64;
        for ((realm, ns), planned) in plan.graphs {
            let Some(from) = planned.from else {
                counted!("store.range index sidecars not carried: their graph's rows were purged or dropped");
                continue;
            };
            let (lo, hi) = crate::namespace_span(realm, ns);
            if carried.iter().any(|s| s.may_hold_in(&lo, hi.as_deref())) {
                counted!("store.range index sidecars not carried: their graph sealed rows while the merge ran");
                continue;
            }
            let to = Self::set_id_of(now.iter().filter(|s| s.may_hold_in(&lo, hi.as_deref())).collect());
            let had = prior.get(&(realm, ns));
            if from == to {
                // The compaction left the graph's set where it was: what was
                // carried to it still is.
                if let Some(had) = had {
                    next.insert((realm, ns), had.clone());
                }
                continue;
            }
            let mut sets = BTreeMap::from([(from, to)]);
            for (&set, &was) in had.into_iter().flatten() {
                if was == from && planned.named.contains(&set) {
                    sets.insert(set, to);
                }
            }
            moved += 1;
            next.insert((realm, ns), sets);
        }
        if next.is_empty() && prior.is_empty() {
            return;
        }
        match self.write_carries(dir, &mut next) {
            Ok(()) => {
                if moved > 0 {
                    counted!("store.graphs whose range index sidecars a compaction carried", moved);
                }
                self.install_index_set_carries(next);
            }
            Err(e) => {
                counted!("store.range index set carries not written");
                engram_observe::log_warn!(
                    "[engram-store] the range-index sidecars this compaction carried were not recorded ({e}): \
                     each graph's persist writes them again"
                );
            }
        }
    }

    /// Write `carries` to [`CARRY_FILE`] in `dir`, atomically: each graph's
    /// part sealed under its namespace key when the store seals at rest, and
    /// bound in the clear when it does not. A graph whose part cannot be
    /// sealed is left out of the record, and of `carries`: its sidecars are
    /// refused, the safe direction. An empty record removes the file.
    fn write_carries(&self, dir: &std::path::Path, carries: &mut IndexSetCarries) -> std::io::Result<()> {
        let at_rest = self.inner_at_rest();
        let mut parts: Vec<u8> = Vec::new();
        let mut written = 0u32;
        carries.retain(|&(realm, ns), sets| {
            let plain = encode_sets(sets);
            let body = match at_rest.as_deref() {
                Some(ar) => match ar.seal_sidecar(realm, ns, CARRY_SEALED_NAME, &plain) {
                    Ok(ct) => ct,
                    Err(_) => {
                        counted!("store.range index set carries of a graph not sealed");
                        return false;
                    }
                },
                None => {
                    let mut body = carry_binding(realm, ns, &plain).to_vec();
                    body.extend_from_slice(&plain);
                    body
                }
            };
            parts.extend_from_slice(&realm.0.to_le_bytes());
            parts.extend_from_slice(&ns.0.to_le_bytes());
            parts.extend_from_slice(&(body.len() as u32).to_le_bytes());
            parts.extend_from_slice(&body);
            written += 1;
            true
        });
        let path = dir.join(CARRY_FILE);
        if written == 0 {
            return match std::fs::remove_file(&path) {
                Err(e) if e.kind() != std::io::ErrorKind::NotFound => Err(e),
                _ => Ok(()),
            };
        }
        let mut bytes = if at_rest.is_some() {
            SEALED_CARRY_MAGIC.to_vec()
        } else {
            BOUND_CARRY_MAGIC.to_vec()
        };
        bytes.extend_from_slice(&written.to_le_bytes());
        bytes.extend_from_slice(&parts);
        let tmp = path.with_extension("carrytmp");
        {
            use std::io::Write;
            let mut f = std::fs::File::create(&tmp)?;
            f.write_all(&bytes)?;
            f.sync_all()?;
        }
        std::fs::rename(&tmp, &path)?;
        engram_log::sync_parent_dir(&path)
    }
}
