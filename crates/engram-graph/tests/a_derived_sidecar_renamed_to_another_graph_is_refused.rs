#![allow(clippy::disallowed_methods)]
//! A derived sidecar is bound to the graph that wrote it (remediation plan
//! NEW-5, the hash).
//!
//! A derived sidecar (`derived-<prefix>.dsc`) holds one graph's adjacency and
//! label membership, and is adopted at a restart instead of rebuilding them.
//! Its table-of-contents hash covered the stamp, the sealed-set id and the
//! table of contents. The sealed-set id is store-wide, so nothing in the file
//! named its graph but the file's NAME: tenant A's file renamed to tenant B's
//! name verified, was adopted, and B answered traversals with A's topology —
//! a wrong answer with every checksum intact.
//!
//! The graph's key prefix — its realm and namespace — is now hashed into the
//! table of contents' hash, so the renamed file does not verify for B. It is
//! refused and counted, and B builds its structures from its own rows.
//!
//! In a store that does not seal at rest the hash is unkeyed, so someone who
//! can write the file and knows the format can recompute it for B's prefix.
//! In a store sealed at rest the check is a MAC under the graph's own key
//! (NEW-5's second half), which refuses a recomputed one: the second test.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use engram_cypher::parse_statement;
use engram_graph::{Dir, Graph, run_query};
use engram_key::{Namespace, Realm};
use engram_store::Store;

type Coord = (Realm, Namespace);

/// The graph whose sidecar is renamed. Its topology is a star.
const THEIRS: Coord = (Realm(1), Namespace(1));

/// The counter a refused table of contents moves.
const REFUSED: &str = "graph.derived sidecar refused: toc hash";
/// The counter an adopted file moves.
const LOADED: &str = "graph.derived sidecars loaded";
/// The counter a table built from the graph's own rows moves.
const BUILT: &str = "graph.adjacency tables built";

struct TmpDir(PathBuf);

impl TmpDir {
    fn new(tag: &str) -> TmpDir {
        use std::sync::atomic::{AtomicU64, Ordering};
        static N: AtomicU64 = AtomicU64::new(0);
        let d = std::env::temp_dir().join(format!(
            "engram-dsc-renamed-{tag}-{}-{}",
            std::process::id(),
            N.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).expect("dir");
        TmpDir(d)
    }
    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TmpDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn stmt(g: &Graph, q: &str) {
    let parsed = parse_statement(q).unwrap_or_else(|e| panic!("{q}: {e}"));
    let txn = g.open_txn();
    let (txn, r) = g.with_txn(txn, || run_query(g, &parsed, BTreeMap::new()));
    match r {
        Ok(_) => g.commit_owned(txn).unwrap_or_else(|e| panic!("commit {q}: {e:?}")),
        Err(e) => {
            g.rollback_owned(txn);
            panic!("{q}: {e:?}");
        }
    }
}

fn count_of(c: &BTreeMap<String, u64>, key: &str) -> u64 {
    c.get(key).copied().unwrap_or(0)
}

/// Nodes `range`, and their relationships: a star from node 0 in their graph,
/// a chain in every other.
fn grow(g: &Graph, star: bool, range: std::ops::Range<i64>) {
    g.set_degree_table_after(0);
    for i in range.clone() {
        stmt(g, &format!("CREATE (:P {{id: {i}}})"));
    }
    for i in range.filter(|i| *i > 0) {
        let from = if star { 0 } else { i - 1 };
        stmt(g, &format!("MATCH (a:P {{id: {from}}}), (b:P {{id: {i}}}) CREATE (a)-[:R]->(b)"));
    }
}

fn warm(g: &Graph) {
    g.set_degree_table_after(0);
    let _ = g.members(Some("P")).expect("members");
    for i in 0..64u64 {
        let _ = g.adjacent_slim(i, Dir::Out, &None);
        let _ = g.adjacent_slim(i, Dir::In, &None);
    }
}

/// Every out-neighbourhood the graph answers.
fn neighbourhoods(g: &Graph) -> Vec<(u64, Vec<u64>)> {
    let mut out = Vec::new();
    for i in 0..64u64 {
        let mut peers: Vec<u64> = g.adjacent_slim(i, Dir::Out, &None).iter().map(|e| e.peer).collect();
        peers.sort_unstable();
        if !peers.is_empty() {
            out.push((i, peers));
        }
    }
    out
}

/// The graph at `to` built alone on a store of its own: the answers it must
/// give whatever else shares its store and its directory.
fn solo(to: Coord) -> Vec<(u64, Vec<u64>)> {
    let g = Graph::new(Store::new(), to.0, to.1);
    grow(&g, false, 0..32);
    neighbourhoods(&g)
}

/// The sidecar file of the graph at `c` in `dir`.
fn sidecar(dir: &Path, c: Coord) -> PathBuf {
    let head = format!("derived-{:08x}{:08x}", c.0.0, c.1.0);
    let found: Vec<PathBuf> = std::fs::read_dir(dir)
        .expect("read dir")
        .filter_map(|e| e.ok().map(|e| e.path()))
        .filter(|p| p.file_name().and_then(|n| n.to_str()).is_some_and(|n| n.starts_with(&head) && n.ends_with(".dsc")))
        .collect();
    assert_eq!(found.len(), 1, "one sidecar for {c:?}: {found:?}");
    found[0].clone()
}

fn their_sidecar_renamed_to(to: Coord) {
    let want = solo(to);
    let dir = TmpDir::new(&format!("{}-{}", to.0.0, to.1.0));
    let store = Store::new();
    let theirs = Arc::new(Graph::new(store.clone(), THEIRS.0, THEIRS.1));
    let other = Arc::new(Graph::new(store.clone(), to.0, to.1));
    for (g, star) in [(&theirs, true), (&other, false)] {
        grow(g, star, 0..24);
    }
    store.seal();
    warm(&theirs);
    warm(&other);
    // Writes above the warms' stamp, so the compaction's publish wins and the
    // sidecars it writes record what the process served.
    for (g, star) in [(&theirs, true), (&other, false)] {
        grow(g, star, 24..32);
    }
    store.seal();
    let cache = store.into_paged(dir.path(), 8 << 20).expect("into paged");
    engram_graph::compact_paged_emitting(&[Arc::clone(&theirs), Arc::clone(&other)], &store, dir.path(), &cache)
        .expect("compaction");
    assert_eq!(neighbourhoods(&other), want, "{to:?}: the premise: sharing a store changes nothing");
    assert_ne!(neighbourhoods(&theirs), want, "{to:?}: the premise: the two topologies differ");

    // The control: a restart of the other graph adopts its own file.
    let restarted = Graph::new(store.clone(), to.0, to.1);
    let (adopted, tr) = engram_observe::with_trace(|| restarted.adopt_derived_sidecar(dir.path()));
    assert!(adopted > 0, "{to:?}: the control: its own sidecar is adopted: {:?}", tr.counters());
    assert_eq!(neighbourhoods(&restarted), want, "{to:?}: the control answers its own topology");

    // Their file renamed to the other graph's name, and the other restarted.
    std::fs::rename(sidecar(dir.path(), THEIRS), sidecar(dir.path(), to)).expect("rename");
    let restarted = Graph::new(store.clone(), to.0, to.1);
    let (adopted, tr) = engram_observe::with_trace(|| restarted.adopt_derived_sidecar(dir.path()));
    let seen = tr.counters().clone();
    // Warmed as a start warms after adopting: what it cannot adopt, it builds.
    let (answered, tr) = engram_observe::with_trace(|| {
        warm(&restarted);
        neighbourhoods(&restarted)
    });
    assert_eq!(
        (adopted, count_of(&seen, LOADED)),
        (0, 0),
        "{to:?}: their sidecar, renamed to the other graph's name, was adopted: {seen:?}"
    );
    assert_eq!(count_of(&seen, REFUSED), 1, "{to:?}: the renamed file is seen and refused: {seen:?}");
    assert_eq!(answered, want, "{to:?}: the other graph answers exactly as it does alone");
    assert!(
        count_of(tr.counters(), BUILT) > 0,
        "{to:?}: and it answers from tables rebuilt from its own rows: {:?}",
        tr.counters()
    );
}

#[test]
fn a_derived_sidecar_renamed_to_another_graph_is_refused() {
    // A sibling namespace of their realm, and a namespace of another realm.
    for to in [(Realm(1), Namespace(2)), (Realm(2), Namespace(1))] {
        their_sidecar_renamed_to(to);
    }
}

/// The same rename in a store sealed at rest, by a writer who holds no key
/// but knows the format: their file put at the other graph's name, and its
/// table of contents' check recomputed for the other graph's prefix, as
/// anyone can compute an unkeyed hash. The check is a MAC under the graph's
/// own key in a sealed store (remediation plan NEW-5, the MAC), and a writer
/// without the key cannot recompute it: the file is refused, and the graph
/// builds from its own rows.
mod a_store_sealed_at_rest {
    use super::*;
    use engram_crypto::{KeyRing, KeyRingConfig, LocalCustodian, MemoryKeyTable, SystemKeyRng};
    use engram_store::AtRest;

    /// The counter a sealed store's refusal of a file without the MAC moves.
    const UNKEYED: &str = "graph.derived sidecar refused: written without the key";

    fn sealed_store() -> Store {
        let rng = Arc::new(SystemKeyRng::new());
        let ring = Arc::new(KeyRing::new(
            Arc::new(LocalCustodian::new(vec![(1, [9; 32])], rng.clone())),
            Arc::new(MemoryKeyTable::new()),
            rng,
            KeyRingConfig::default(),
        ));
        Store::with_at_rest(AtRest::new(ring, Arc::new(|| 1)))
    }

    /// The key prefix a sidecar's name spells.
    fn prefix_of(path: &Path) -> Vec<u8> {
        let name = path.file_name().and_then(|n| n.to_str()).expect("name");
        let hex = name.strip_prefix("derived-").and_then(|n| n.strip_suffix(".dsc")).expect("a sidecar name");
        (0..hex.len()).step_by(2).map(|i| u8::from_str_radix(&hex[i..i + 2], 16).expect("hex")).collect()
    }

    fn le64(b: &[u8], at: usize) -> u64 {
        u64::from_le_bytes(b[at..at + 8].try_into().expect("8"))
    }

    /// `file` as a writer without keys would forge it for the graph whose
    /// prefix is `to`: as it is (renamed only), and with the table of
    /// contents' record of its writer rewritten to `to` and its check
    /// recomputed, unkeyed, for `to`'s prefix — once claiming a hash, once
    /// claiming a MAC. Format v5: `stamp | sealed set | toc offset | toc
    /// length | toc check | keyed | magic | version`, the TOC opening with its
    /// writer's prefix (length first), the check over the stamp, the sealed
    /// set, the keyed flag, the reader's prefix (length first) and the TOC.
    fn forged_for(file: &[u8], to: &[u8]) -> Vec<Vec<u8>> {
        let f = file.len() - 76;
        assert_eq!(&file[file.len() - 4..], &5u32.to_le_bytes(), "a v5 sidecar");
        let (stamp, sealed, toc_at, toc_len) = (le64(file, f), le64(file, f + 8), le64(file, f + 16), le64(file, f + 24));
        let (toc_at, toc_len) = (toc_at as usize, toc_len as usize);
        let toc = &file[toc_at..toc_at + toc_len];
        let writer_len = u32::from_le_bytes(toc[..4].try_into().expect("4")) as usize;
        assert_eq!(writer_len, to.len(), "the premise: every graph's prefix is one length");
        let mut toc_for_to = toc.to_vec();
        toc_for_to[4..4 + writer_len].copy_from_slice(to);
        let mut out = vec![file.to_vec()];
        for flag in [0u32, 1] {
            let mut h = blake3::Hasher::new();
            h.update(&stamp.to_le_bytes());
            h.update(&sealed.to_le_bytes());
            h.update(&flag.to_le_bytes());
            h.update(&(to.len() as u32).to_le_bytes());
            h.update(to);
            h.update(&toc_for_to);
            let mut forged = file.to_vec();
            forged[toc_at..toc_at + toc_len].copy_from_slice(&toc_for_to);
            forged[f + 32..f + 64].copy_from_slice(h.finalize().as_bytes());
            forged[f + 64..f + 68].copy_from_slice(&flag.to_le_bytes());
            out.push(forged);
        }
        out
    }

    fn their_sidecar_forged_for(to: Coord) {
        let want = solo(to);
        let dir = TmpDir::new(&format!("sealed-{}-{}", to.0.0, to.1.0));
        let store = sealed_store();
        let theirs = Arc::new(Graph::new(store.clone(), THEIRS.0, THEIRS.1));
        let other = Arc::new(Graph::new(store.clone(), to.0, to.1));
        for (g, star) in [(&theirs, true), (&other, false)] {
            grow(g, star, 0..24);
        }
        store.seal();
        warm(&theirs);
        warm(&other);
        for (g, star) in [(&theirs, true), (&other, false)] {
            grow(g, star, 24..32);
        }
        store.seal();
        let cache = store.into_paged(dir.path(), 8 << 20).expect("into paged");
        engram_graph::compact_paged_emitting(&[Arc::clone(&theirs), Arc::clone(&other)], &store, dir.path(), &cache)
            .expect("compaction");
        assert_eq!(neighbourhoods(&other), want, "{to:?}: the premise: sharing a store changes nothing");
        assert_ne!(neighbourhoods(&theirs), want, "{to:?}: the premise: the two topologies differ");

        // The control: a restart of the other graph adopts its own file.
        let restarted = Graph::new(store.clone(), to.0, to.1);
        assert!(restarted.adopt_derived_sidecar(dir.path()) > 0, "{to:?}: the control: its own sidecar is adopted");
        assert_eq!(neighbourhoods(&restarted), want, "{to:?}: the control answers its own topology");

        let (from, at) = (sidecar(dir.path(), THEIRS), sidecar(dir.path(), to));
        let target = prefix_of(&at);
        let file = std::fs::read(&from).expect("their file");
        for (arm, forged) in forged_for(&file, &target).into_iter().enumerate() {
            std::fs::write(&at, &forged).expect("plant");
            let restarted = Graph::new(store.clone(), to.0, to.1);
            let (adopted, tr) = engram_observe::with_trace(|| restarted.adopt_derived_sidecar(dir.path()));
            let seen = tr.counters().clone();
            let (answered, tr) = engram_observe::with_trace(|| {
                warm(&restarted);
                neighbourhoods(&restarted)
            });
            assert_eq!(
                (adopted, count_of(&seen, LOADED)),
                (0, 0),
                "{to:?}, forgery {arm}: their sidecar under the other graph's name, its check \
                 recomputed without the key, was adopted: {seen:?}"
            );
            assert_eq!(
                count_of(&seen, REFUSED) + count_of(&seen, UNKEYED),
                1,
                "{to:?}, forgery {arm}: the forged file is seen and refused: {seen:?}"
            );
            assert_eq!(answered, want, "{to:?}, forgery {arm}: the other graph answers exactly as it does alone");
            assert!(count_of(tr.counters(), BUILT) > 0, "{to:?}, forgery {arm}: rebuilt from its own rows");
        }
    }

    #[test]
    fn a_derived_sidecar_renamed_to_another_graph_is_refused() {
        for to in [(Realm(1), Namespace(2)), (Realm(2), Namespace(1))] {
            their_sidecar_forged_for(to);
        }
    }
}
