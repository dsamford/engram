//! A node written under a higher record bound is kept whole under a lower
//! one: reopened (its log replayed), compacted, backed up and restored, and
//! read back equal each time; only a new write past the bound is refused
//! (ledger L-2402). A store written before the bound may hold records between
//! 1 and 4 GiB: none of the paths that restore one goes through a put, so
//! none refuses it. A resident store, and a paged one as a loaded server runs:
//! replayed, spilled and compacted by the streamed writer, reopened from its
//! segments, backed up while it serves and restored. The bound runs at 2 and
//! then 1 MiB through the store's lever.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use engram_cypher::{Value, parse_any};
use engram_graph::{Graph, run_stmt};
use engram_key::{Namespace, Realm};
use engram_server::backup::{backup, restore};
use engram_server::paged_backup::{PagedBackupOptions, backup_paged, restore_paged, restored_wal};
use engram_store::Store;

const MIB: usize = 1 << 20;

fn fresh_dir(tag: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("engram-record-bound-{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).expect("temp dir");
    d
}

fn run(g: &Graph, src: &str, params: &[(&str, Value)]) -> Result<Vec<Vec<Value>>, String> {
    let stmt = parse_any(src).unwrap_or_else(|e| panic!("parse `{src}`: {e}"));
    let params: BTreeMap<String, Value> = params.iter().map(|(k, v)| (k.to_string(), v.clone())).collect();
    run_stmt(g, &stmt, params).map(|a| a.rows).map_err(|e| e.to_string())
}

/// Opened under the lower bound, as a server built with it would open it.
fn open(dir: &Path, bound: usize) -> (Store, Graph) {
    let store = Store::open_wal(&dir.join("engram.wal")).expect("open the log");
    store.set_max_record_bytes(bound);
    let g = Graph::new(store.clone(), Realm(1), Namespace(1));
    (store, g)
}

fn kept(g: &Graph, s: &Value, when: &str) {
    assert_eq!(
        run(g, "MATCH (n:Big) RETURN n.s = $s, count(n)", &[("s", s.clone())]).expect("read"),
        vec![vec![Value::Bool(true), Value::Int(1)]],
        "{when}: the node written under the higher bound is not kept whole"
    );
    let e = run(g, "MATCH (n:Big) SET n.s = $t", &[("t", Value::Str("t".repeat(2 * MIB - 4096)))])
        .expect_err("a new write past the bound was taken");
    assert!(e.contains("past the store's bound"), "{when}: {e}");
}

#[test]
fn a_node_written_under_a_higher_bound_is_kept_and_only_a_new_write_refused() {
    let (src, bak_dir, out) = (fresh_dir("src"), fresh_dir("bak"), fresh_dir("out"));
    let s = Value::Str("s".repeat(2 * MIB - 4096));
    {
        let (store, g) = open(&src, 2 * MIB);
        run(&g, "CREATE (:Big {s: $s})", &[("s", s.clone())]).expect("a node under the bound of its day");
        store.set_max_record_bytes(MIB);
        kept(&g, &s, "written");
        store.seal();
        store.compact_all();
        kept(&g, &s, "compacted");
    }
    let (store, g) = open(&src, MIB);
    kept(&g, &s, "reopened");
    store.seal();
    store.compact_all();
    kept(&g, &s, "reopened and compacted");
    let bak = bak_dir.join("b.wal");
    backup(&src, &bak).expect("backup");
    drop(g);
    drop(store);
    restore(&bak, &out, None).expect("restore");
    let (_, restored) = open(&out, MIB);
    kept(&restored, &s, "restored");
    for d in [src, bak_dir, out] {
        let _ = std::fs::remove_dir_all(d);
    }
}

/// A paged store, as a loaded server runs: its segments in `dir`, its log at `wal`,
/// opened under `bound`.
fn open_paged(dir: &Path, wal: &Path, bound: usize) -> (Store, std::sync::Arc<engram_store::paged::BlockCache>, Graph) {
    let (store, cache) = Store::open_paged_dir_with_wal(dir, 8 << 20, wal).expect("open the paged store");
    store.set_max_record_bytes(bound);
    let g = Graph::new(store.clone(), Realm(1), Namespace(1));
    (store, cache, g)
}

/// Its sealed tables spilled into segments by the streamed writer, and the
/// log checkpointed behind them, as the server's maintenance does.
fn spill(store: &Store, dir: &Path, cache: &std::sync::Arc<engram_store::paged::BlockCache>) {
    store.seal();
    let (_, below) = store.spill_sealed_into_reporting(dir, cache).expect("spill");
    if let Some(below) = below {
        store.checkpoint_wal(below).expect("checkpoint");
    }
}

#[test]
fn a_node_written_under_a_higher_bound_is_kept_by_a_paged_store_and_only_a_new_write_refused() {
    let root = fresh_dir("paged");
    let (dir, wal) = (root.join("store"), root.join("wal").join("engram.wal"));
    std::fs::create_dir_all(&dir).expect("store dir");
    std::fs::create_dir_all(root.join("wal")).expect("wal dir");
    let s = Value::Str("s".repeat(2 * MIB - 4096));
    {
        let (store, _cache, g) = open_paged(&dir, &wal, 2 * MIB);
        run(&g, "CREATE (:Big {s: $s})", &[("s", s.clone())]).expect("a node under the bound of its day");
        store.set_max_record_bytes(MIB);
        kept(&g, &s, "paged, written");
    }
    {
        // Its record in the log alone: the reopen replays it.
        let (store, cache, g) = open_paged(&dir, &wal, MIB);
        kept(&g, &s, "paged, replayed");
        spill(&store, &dir, &cache);
        kept(&g, &s, "paged, spilled");
        // A second segment, so the compaction merges.
        run(&g, "CREATE (:Small {s: 'x'})", &[]).expect("a node within the bound");
        spill(&store, &dir, &cache);
        store.compact_paged_to_dir(&dir, &cache).expect("a paged compaction");
        kept(&g, &s, "paged, compacted");
    }
    let (store, cache, g) = open_paged(&dir, &wal, MIB);
    kept(&g, &s, "paged, reopened from its segments");
    let dest = root.join("backup");
    let opts = PagedBackupOptions {
        paged_dir: &dir,
        wal_path: &wal,
        at_rest: None,
        read_bytes_per_sec: 0,
        after_cut: None,
        stop: None,
    };
    backup_paged(&store, &dest, &opts).expect("a paged backup");
    drop(g);
    drop(cache);
    drop(store);
    let target = root.join("restored");
    restore_paged(&dest, &target, None, None).expect("its restore");
    let rwal = restored_wal(&target).expect("the restored log");
    let (rstore, rcache, restored) = open_paged(&target, &rwal, MIB);
    kept(&restored, &s, "paged, restored");
    // Every handle on the restored files let go of first: Windows keeps a
    // directory whose files are open.
    drop(restored);
    drop(rcache);
    drop(rstore);
    let _ = std::fs::remove_dir_all(root);
}
