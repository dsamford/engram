//! A derived-structure sidecar, as read back at boot. It is adopted instead of
//! rebuilding, so its bytes are only as trustworthy as the disk: a corrupt or
//! crafted file must be declined — never a panic — and the graph rebuilds.
//!
//! Read as the sidecar of realm 7, namespace 1, named and checked by the key
//! prefix that graph binds into its table of contents, so an input written
//! for it can pass that check and the records beyond it are searched too.
//! Seeds: `corpus/derived_sidecar_decode/*.seed`, sidecars a compaction and a
//! persist wrote for that graph, written by `write_the_derived_sidecar_fuzz_seeds`
//! in `crates/engram-graph/tests/derived_sidecar_fuzz_seeds.rs`.
#![no_main]

use std::sync::OnceLock;

use engram_graph::derived_sidecar::{read_back, sidecar_path};
use engram_key::{KeyPrefix, Kind, Namespace, Partition, Realm};
use libfuzzer_sys::fuzz_target;

/// The sidecar's footer, as `derived_sidecar` writes it.
const FOOTER_LEN: usize = 8 + 8 + 8 + 8 + 32 + 4 + 4 + 4;

fn dir() -> &'static std::path::Path {
    static DIR: OnceLock<std::path::PathBuf> = OnceLock::new();
    DIR.get_or_init(|| {
        let d = std::env::temp_dir().join(format!("engram-fuzz-sidecar-{}", std::process::id()));
        std::fs::create_dir_all(&d).expect("a scratch directory");
        d
    })
}

/// The key prefix the graph of realm 7, namespace 1 names its sidecar by and
/// binds into the sidecar's table of contents: its index rows' prefix.
fn prefix() -> &'static [u8] {
    static PREFIX: OnceLock<Vec<u8>> = OnceLock::new();
    PREFIX.get_or_init(|| {
        let mut out = Vec::new();
        KeyPrefix {
            realm: Realm(7),
            namespace: Namespace(1),
            kind: Kind::INDEX_ENTRY,
            partition: Partition(0),
        }
        .encode_into(&mut out);
        out
    })
}

fuzz_target!(|data: &[u8]| {
    let path = sidecar_path(dir(), prefix());
    if std::fs::write(&path, data).is_err() {
        return;
    }
    // Every vintage the footer could name, including the one it does: the
    // sealed-set id, little-endian, after the stamp at the head of the
    // 76-byte footer (stamp, sealed-set id, the table's offset and length,
    // its hash, the keyed flag, the magic and the version).
    let stamp = data.get(data.len().saturating_sub(FOOTER_LEN)..).map_or(0, |f| {
        f.get(8..16).map_or(0, |b| u64::from_le_bytes(b.try_into().unwrap_or([0; 8])))
    });
    let _ = read_back(dir(), prefix(), stamp);
    let _ = read_back(dir(), prefix(), 0);
});
