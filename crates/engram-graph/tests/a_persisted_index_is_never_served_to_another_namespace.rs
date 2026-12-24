#![allow(clippy::disallowed_methods)]
//! Security milestone §2.7: a persisted range index is served only to the
//! `(realm, namespace)` that wrote it.
//!
//! Index-at-seal sidecars were named `idx-<token>.idx`, and loaded into one
//! store-wide map keyed by the token alone. But a property token is minted per
//! graph — the dictionary lives under each graph's own KV prefix — so two
//! tenants sharing a store routinely give unrelated properties the SAME token
//! number. The server persists every graph's declared indexes into one
//! directory, and after a restart the reader asked `persisted_index(token)`
//! with its own token: tenant B was served tenant A's index, built from tenant
//! A's values, whenever the two tokens coincided. The vintage check could not
//! refuse it, because the clock it compares against belongs to the shared
//! store, not to the graph.
//!
//! Two directions, because a one-direction gate proves nothing: the foreign
//! graph must NOT be served the sidecar, and the graph that wrote it MUST still
//! be — otherwise "never served" could be satisfied by a loader that loads
//! nothing at all. Two more cases pin the migration: a sidecar written under
//! the old token-only name, and one written in the clear before its name was
//! bound, are not adopted by anyone.

use std::collections::BTreeMap;
use std::sync::Arc;

use engram_crypto::{KeyRing, KeyRingConfig, LocalCustodian, MemoryKeyTable, SystemKeyRng};
use engram_cypher::Value;
use engram_graph::Graph;
use engram_key::{Namespace, Realm};
use engram_store::{AtRest, Store};

const WHOLE: &str = "graph.range index served from disk";
const BUILT: &str = "graph.range index builds";
const LEGACY: &str = "store.legacy index sidecar not adopted";
const RENAMED: &str = "store.index sidecar under another name not adopted";
const UNBOUND: &str = "store.unbound index sidecar not adopted";
const CLEAR_IN_SEALED: &str = "store.index sidecar in the clear refused by a store that seals";

/// A temp dir that removes itself; unique by pid + a process-local counter.
struct TmpDir(std::path::PathBuf);

impl TmpDir {
    fn new(tag: &str) -> TmpDir {
        use std::sync::atomic::{AtomicU64, Ordering};
        static N: AtomicU64 = AtomicU64::new(0);
        let mut p = std::env::temp_dir();
        p.push(format!(
            "engram-foreign-idx-{}-{}-{}",
            tag,
            std::process::id(),
            N.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = std::fs::remove_dir_all(&p);
        std::fs::create_dir_all(&p).expect("mkdir");
        TmpDir(p)
    }
    fn path(&self) -> &std::path::Path {
        &self.0
    }
}

impl Drop for TmpDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn count_of(c: &BTreeMap<String, u64>, key: &str) -> u64 {
    c.get(key).copied().unwrap_or(0)
}

fn node(g: &Graph, prop: &str, value: &str) -> u64 {
    let mut m = BTreeMap::new();
    m.insert(prop.to_string(), Value::Str(value.to_string()));
    g.create_node(&["Item".into()], &m).expect("create")
}

/// Tenant A holds `secret` values; tenant B holds `status` values. Built the
/// same way in both graphs, so the one property each mints gets the same token
/// number in each — the collision this test depends on, asserted rather than
/// assumed. Returns B's ids whose status is `open`.
fn two_tenants(store: &Store, a: (Realm, Namespace), b: (Realm, Namespace)) -> Vec<u64> {
    let ga = Graph::new(store.clone(), a.0, a.1);
    let gb = Graph::new(store.clone(), b.0, b.1);
    for i in 0..200 {
        node(&ga, "secret", &format!("s-{i}"));
    }
    let mut open = Vec::new();
    for i in 0..50 {
        let status = if i % 5 == 0 { "open" } else { "closed" };
        let id = node(&gb, "status", status);
        if status == "open" {
            open.push(id);
        }
    }
    assert_eq!(
        ga.prop_token_peek("secret"),
        gb.prop_token_peek("status"),
        "the premise: two graphs on one store gave unrelated properties the same token"
    );
    open
}

/// Page the store out, persist ONLY tenant A's index, and reopen the directory
/// — the server's quiescent maintenance tick followed by a restart.
fn persist_a_and_reopen(store: Store, dir: &TmpDir, a: (Realm, Namespace)) -> Store {
    store.seal();
    let _ = store.into_paged(dir.path(), 1 << 20).expect("into_paged");
    let ga = Graph::new(store.clone(), a.0, a.1);
    assert_eq!(
        ga.persist_indexes(dir.path(), &["secret"]).expect("persist"),
        1,
        "tenant A's sidecar was written"
    );
    drop(ga);
    drop(store);
    let (reopened, _cache) = Store::open_paged_dir(dir.path(), 1 << 20).expect("reopen");
    reopened
}

fn probe(g: &Graph, prop: &str, value: &str) -> (Vec<u64>, BTreeMap<String, u64>) {
    let v = Value::Str(value.to_string());
    let (ids, tr) = engram_observe::with_trace(|| {
        g.index_probe_eq(prop, &v, None)
            .expect("probe")
            .expect("servable")
    });
    (ids, tr.counters().clone())
}

fn the_foreign_graph_is_refused_and_the_owner_is_served(
    tag: &str,
    a: (Realm, Namespace),
    b: (Realm, Namespace),
) {
    let dir = TmpDir::new(tag);
    let store = Store::new();
    let open = two_tenants(&store, a, b);
    let reopened = persist_a_and_reopen(store, &dir, a);

    // Tenant B never wrote a sidecar, so it must build its own index — and
    // answer from its own rows.
    let gb = Graph::new(reopened.clone(), b.0, b.1);
    let (ids, c) = probe(&gb, "status", "open");
    assert_eq!(
        count_of(&c, WHOLE),
        0,
        "{tag}: tenant B was served a persisted index it did not write: {c:?}"
    );
    assert_eq!(count_of(&c, BUILT), 1, "{tag}: B builds its own: {c:?}");
    assert_eq!(ids, open, "{tag}: B answers from B's rows");

    // The positive control: tenant A still gets its own sidecar.
    let ga = Graph::new(reopened, a.0, a.1);
    let (ids, c) = probe(&ga, "secret", "s-7");
    assert_eq!(
        count_of(&c, WHOLE),
        1,
        "{tag}: the owner must still be served its sidecar, or this test \
         would pass against a loader that loads nothing: {c:?}"
    );
    assert_eq!(ids.len(), 1, "{tag}: one node carries s-7");
}

#[test]
fn a_persisted_index_is_not_served_to_another_realm() {
    the_foreign_graph_is_refused_and_the_owner_is_served(
        "realm",
        (Realm(1), Namespace(1)),
        (Realm(2), Namespace(1)),
    );
}

#[test]
fn a_persisted_index_is_not_served_to_another_namespace_of_the_same_realm() {
    the_foreign_graph_is_refused_and_the_owner_is_served(
        "namespace",
        (Realm(1), Namespace(1)),
        (Realm(1), Namespace(2)),
    );
}

/// Remediation plan NEW-5: a sidecar RENAMED to another graph's name. In a
/// store that does not seal at rest the file's own BLAKE3 covered its vintage
/// and its entries but not its name, and both graphs' indexes are built at the
/// one store clock, so tenant A's file under tenant B's name verified, matched
/// B's vintage, and B was served A's values. The name is now bound to the
/// vintage and the entries: the renamed file is seen and refused, and B builds
/// its own index.
#[test]
fn a_range_index_sidecar_renamed_to_another_graph_is_refused() {
    let a = (Realm(1), Namespace(1));
    for (tag, b) in [
        ("renamed-namespace", (Realm(1), Namespace(2))),
        ("renamed-realm", (Realm(2), Namespace(1))),
    ] {
        let dir = TmpDir::new(tag);
        let store = Store::new();
        let open = two_tenants(&store, a, b);
        store.seal();
        let _ = store.into_paged(dir.path(), 1 << 20).expect("into_paged");
        let ga = Graph::new(store.clone(), a.0, a.1);
        let gb = Graph::new(store.clone(), b.0, b.1);
        assert_eq!(ga.persist_indexes(dir.path(), &["secret"]).expect("persist"), 1);
        assert_eq!(gb.persist_indexes(dir.path(), &["status"]).expect("persist"), 1);
        let token = ga.prop_token_peek("secret").expect("minted");
        drop((ga, gb, store));

        // The control: B is served its own sidecar.
        let (control, _cache) = Store::open_paged_dir(dir.path(), 1 << 20).expect("reopen");
        let (ids, c) = probe(&Graph::new(control, b.0, b.1), "status", "open");
        assert_eq!((count_of(&c, WHOLE), &ids), (1, &open), "{tag}: the control: {c:?}");

        // A's sidecar renamed over B's.
        let name = |(r, n): (Realm, Namespace)| dir.path().join(format!("idx-{:08x}{:08x}-{token}.idx", r.0, n.0));
        std::fs::rename(name(a), name(b)).expect("rename");
        let ((reopened, _cache), tr) =
            engram_observe::with_trace(|| Store::open_paged_dir(dir.path(), 1 << 20).expect("reopen"));
        let (ids, c) = probe(&Graph::new(reopened, b.0, b.1), "status", "open");
        assert_eq!(count_of(&c, WHOLE), 0, "{tag}: B was served A's sidecar under its own name: {c:?}");
        assert_eq!(count_of(&c, BUILT), 1, "{tag}: B builds its own: {c:?}");
        assert_eq!(ids, open, "{tag}: B answers from B's rows");
        assert_eq!(
            count_of(tr.counters(), RENAMED),
            1,
            "{tag}: the renamed sidecar is seen and refused: {:?}",
            tr.counters()
        );
    }
}

/// The migration: a sidecar under the old token-only name carries no
/// coordinate, so it cannot be attributed to a graph and is adopted by none —
/// not even the one that happens to have written it. It costs one rebuild.
#[test]
fn a_sidecar_under_the_legacy_token_only_name_is_adopted_by_no_one() {
    let a = (Realm(1), Namespace(1));
    let dir = TmpDir::new("legacy");
    let store = Store::new();
    let ga = Graph::new(store.clone(), a.0, a.1);
    for i in 0..200 {
        node(&ga, "secret", &format!("s-{i}"));
    }
    let token = ga.prop_token_peek("secret").expect("minted");
    drop(ga);
    let reopened = persist_a_and_reopen(store, &dir, a);
    drop(reopened);

    // Rename the sidecar to the name every build before this fix wrote.
    let written: Vec<std::path::PathBuf> = std::fs::read_dir(dir.path())
        .expect("read_dir")
        .filter_map(|e| e.ok())
        .map(|e| e.path())
        .filter(|p| {
            p.file_name()
                .and_then(|n| n.to_str())
                .is_some_and(|n| n.starts_with("idx-") && n.ends_with(".idx"))
        })
        .collect();
    assert_eq!(written.len(), 1, "one sidecar: {written:?}");
    let legacy = dir.path().join(format!("idx-{token}.idx"));
    if written[0] != legacy {
        std::fs::rename(&written[0], &legacy).expect("rename to the legacy name");
    }

    let (reopen, tr) =
        engram_observe::with_trace(|| Store::open_paged_dir(dir.path(), 1 << 20).expect("reopen"));
    assert_eq!(
        count_of(tr.counters(), LEGACY),
        1,
        "the legacy sidecar is seen and refused, not silently skipped: {:?}",
        tr.counters()
    );
    // And removed (the R3 review of NEW-8+L10): no catalogue can claim it, so
    // nothing else would — a property's values in sorted order, kept through
    // DROP INDEX, ENCRYPT and a shred.
    assert!(!legacy.exists(), "the legacy sidecar is still on disk");
    assert_eq!(count_of(tr.counters(), "store.legacy index sidecar removed"), 1, "{:?}", tr.counters());
    let ga = Graph::new(reopen.0, a.0, a.1);
    let (ids, c) = probe(&ga, "secret", "s-7");
    assert_eq!(count_of(&c, WHOLE), 0, "not adopted: {c:?}");
    assert_eq!(count_of(&c, BUILT), 1, "rebuilt instead: {c:?}");
    assert_eq!(ids.len(), 1, "and the answer is right regardless");
}

/// The file the store persists `c`'s index of `token` to.
fn sidecar_path(dir: &TmpDir, c: (Realm, Namespace), token: u32) -> std::path::PathBuf {
    dir.path().join(format!("idx-{:08x}{:08x}-{token}.idx", c.0.0, c.1.0))
}

/// Tenant A's `secret` index persisted and served back (the control), then
/// its file replaced by the image in the clear — bare, as a build before
/// remediation plan NEW-5 wrote it, or `bound` behind the `ENGRIDWP` set, its
/// segments and the binding a clear sidecar carries — and the directory reopened. `sealed` runs it
/// in a store that seals at rest, where the same bytes are a plaintext file
/// planted beside ciphertext. The image is A's own, at A's own vintage, so
/// only what the file lacks can refuse it: a binding, in a store that does
/// not seal; a seal, in one that does (remediation plan M20), where the file
/// is also deleted.
fn a_clear_image_is_refused(tag: &str, sealed: bool, bound: bool) {
    let a = (Realm(1), Namespace(1));
    let dir = TmpDir::new(tag);
    let ring = sealed.then(|| {
        let rng = Arc::new(SystemKeyRng::new());
        Arc::new(KeyRing::new(
            Arc::new(LocalCustodian::new(vec![(1, [9; 32])], rng.clone())),
            Arc::new(MemoryKeyTable::new()),
            rng,
            KeyRingConfig::default(),
        ))
    });
    let at_rest = || ring.as_ref().map(|r| AtRest::new(Arc::clone(r), Arc::new(|| 1)));
    let store = at_rest().map_or_else(Store::new, Store::with_at_rest);
    let ga = Graph::new(store.clone(), a.0, a.1);
    for i in 0..200 {
        node(&ga, "secret", &format!("s-{i}"));
    }
    let token = ga.prop_token_peek("secret").expect("minted");
    store.seal();
    let _ = store.into_paged(dir.path(), 1 << 20).expect("into_paged");
    assert_eq!(ga.persist_indexes(dir.path(), &["secret"]).expect("persist"), 1);
    drop((ga, store));

    // The control: the file as written is A's, and A is served it.
    let (control, _cache) = Store::open_paged_dir_with(dir.path(), 1 << 20, at_rest()).expect("reopen");
    let (ids, c) = probe(&Graph::new(control, a.0, a.1), "secret", "s-7");
    assert_eq!((count_of(&c, WHOLE), ids.len()), (1, 1), "{tag}: the control: {c:?}");

    // The bare image, as a build before the binding left it.
    let path = sidecar_path(&dir, a, token);
    let bytes = std::fs::read(&path).expect("read the sidecar");
    // Each form records the sealed set of its graph it was written over,
    // eight bytes, after its magic, then the count and list of its segments.
    let head_of = |rest: &[u8]| {
        let count = u32::from_le_bytes(rest[8..12].try_into().expect("the count")) as usize;
        12 + 16 * count
    };
    let (head, image) = match at_rest() {
        None => {
            let rest = bytes.strip_prefix(b"ENGRIDWP").expect("a bound file in the clear");
            let (head, rest) = rest.split_at(head_of(rest));
            (head.to_vec(), rest[32..].to_vec())
        }
        Some(ar) => {
            let rest = bytes.strip_prefix(b"ENGRIDWQ").expect("a sealed file");
            let (head, ct) = rest.split_at(head_of(rest));
            let name = path.file_name().and_then(|n| n.to_str()).expect("name");
            // The envelope is bound to the name, the set and its segments.
            let mut bound_to = name.as_bytes().to_vec();
            bound_to.push(0);
            bound_to.extend_from_slice(&head[..8]);
            bound_to.push(0);
            bound_to.extend_from_slice(&head[8..]);
            let image = ar
                .open_sidecar(a.0, a.1, &bound_to, ct)
                .expect("the sidecar opens")
                .expect("not shredded");
            (head.to_vec(), image)
        }
    };
    let planted = if bound {
        // The binding a clear sidecar carries: an unkeyed hash of its name,
        // its vintage, its graph's sealed set and that set's segments, and
        // its image's own hash, which anyone can compute.
        let name = path.file_name().and_then(|n| n.to_str()).expect("name");
        let index = engram_store::RangeIndex::from_bytes(&image, engram_store::IndexDef::new(token, engram_store::PropertyId(token)))
            .expect("the image parses");
        let mut h = blake3::Hasher::new();
        h.update(b"engram-index-sidecar-name-v3\0");
        h.update(&(name.len() as u32).to_le_bytes());
        h.update(name.as_bytes());
        h.update(&index.as_of().to_le_bytes());
        h.update(&head);
        h.update(&image[image.len() - 32..]);
        let mut out = b"ENGRIDWP".to_vec();
        out.extend_from_slice(&head);
        out.extend_from_slice(h.finalize().as_bytes());
        out.extend_from_slice(&image);
        out
    } else {
        image.clone()
    };
    std::fs::write(&path, &planted).expect("plant the image in the clear");

    let ((reopened, _cache), tr) =
        engram_observe::with_trace(|| Store::open_paged_dir_with(dir.path(), 1 << 20, at_rest()).expect("reopen"));
    let refusal = if sealed { CLEAR_IN_SEALED } else { UNBOUND };
    assert_eq!(
        count_of(tr.counters(), refusal),
        1,
        "{tag}: the file in the clear is seen and refused, not silently skipped: {:?}",
        tr.counters()
    );
    if sealed {
        assert!(!path.exists(), "{tag}: a sidecar in the clear was left beside sealed data");
    }
    let (ids, c) = probe(&Graph::new(reopened, a.0, a.1), "secret", "s-7");
    assert_eq!(count_of(&c, WHOLE), 0, "{tag}: the unbound image was served: {c:?}");
    assert_eq!(count_of(&c, BUILT), 1, "{tag}: rebuilt instead: {c:?}");
    assert_eq!(ids.len(), 1, "{tag}: and the answer is right regardless");
}

/// Remediation plan NEW-5: a range-index sidecar written in the clear is
/// bound to its name, and one without the binding — every such file written
/// before it — names no graph, the same answer as a legacy name. It is
/// adopted by no one, not even the graph whose image it is, and costs one
/// rebuild.
#[test]
fn a_range_index_sidecar_written_in_the_clear_without_a_binding_is_refused() {
    a_clear_image_is_refused("unbound", false, false);
}

/// The same bare image planted in a store that seals at rest: a writer
/// without keys cannot seal a file, and a sealed store refuses every file in
/// the clear (remediation plan M20).
#[test]
fn a_range_index_image_planted_in_the_clear_in_a_sealed_store_is_refused() {
    a_clear_image_is_refused("unbound-sealed", true, false);
}

/// And with the binding a clear sidecar carries in front of it, which needs
/// no key to compute: still refused, and deleted (remediation plan M20, from
/// NEW-5a).
#[test]
fn a_range_index_image_planted_in_the_clear_with_its_binding_in_a_sealed_store_is_refused() {
    a_clear_image_is_refused("bound-sealed", true, true);
}
