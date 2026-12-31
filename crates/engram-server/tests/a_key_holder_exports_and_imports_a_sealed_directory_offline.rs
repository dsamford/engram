//! A key holder keeps a cleartext export (the owner's rule, 2026-09-30): the
//! offline dataset tool, given a security configuration, opens a data
//! directory encrypted at rest with the keys it names — its `[keys]`, or the
//! keystore generated beside the directory — where the keyless tool refuses
//! it (remediation plan L-1340, and the keyed tool NEW-11's design names).
//!
//! # What this guards
//!
//! * The export decrypts what the directory holds at rest — every record a
//!   keyed beacon covers, or those of a point in time — and writes it in the
//!   clear, to a new file only its owner may read, never among a data
//!   directory's own files; the act is on the configuration's audit trail
//!   before a byte is written, and holds the key table, so beside a holder of
//!   the keys it is refused and writes nothing.
//! * The import seals what it loads, into a directory already encrypted at
//!   rest and into one that holds no data, which it encrypts first as a
//!   server's first boot would: neither log holds a loaded value in the
//!   clear, and a store opened under the keys reads every one.
//! * Without its keys a sealed directory is still refused both ways, and so,
//!   with them, is one whose marker was deleted.

#![allow(clippy::disallowed_methods)]

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use engram_cypher::{Value, parse_any};
use engram_graph::{Graph, run_stmt};
use engram_key::{Namespace, Realm};
use engram_server::at_rest::MARKER;
use engram_server::config::SecurityConfig;
use engram_server::dataset::{DatasetError, Format, export, export_keyed, import, import_keyed};
use engram_store::Store;

fn fresh_dir(tag: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("engram-keyed-dataset-{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).expect("temp dir");
    d
}

fn run(g: &Graph, src: &str) -> Vec<Vec<Value>> {
    let stmt = parse_any(src).unwrap_or_else(|e| panic!("parse `{src}`: {e}"));
    run_stmt(g, &stmt, BTreeMap::new())
        .unwrap_or_else(|e| panic!("run `{src}`: {e}"))
        .rows
}

/// The configuration of a key holder whose keys are kept in `keys`, away
/// from the data directory, and whose audit trail is kept beside it.
fn keyed(keys: &Path) -> SecurityConfig {
    SecurityConfig::parse(&keyed_text(keys)).expect("the configuration parses")
}

/// [`keyed`]'s text, as a `--config` file holds it.
fn keyed_text(keys: &Path) -> String {
    std::fs::create_dir_all(keys).expect("the keys' directory");
    format!(
        "[auth]\nmode = \"off\"\n[keys]\nkeystore = '{}'\nunlock_file = '{}'\nallow_colocated_unlock = true\n",
        keys.join("keystore").display(),
        keys.join("unlock").display()
    )
}

/// A graph over `data`'s log, sealed at rest under `sec`'s keys as a
/// server's boot opens it — encrypting it first when it holds nothing.
fn sealed_graph(sec: &SecurityConfig, data: &Path) -> (Store, Graph) {
    let ar = engram_server::at_rest::prepare(sec, data).expect("a boot").at_rest.expect("encrypted at rest");
    let store = Store::open_wal_with(&data.join("engram.wal"), Some(ar)).expect("open sealed");
    (store.clone(), Graph::new(store, Realm(1), Namespace(1)))
}

/// Every Doc's note, by `i`.
fn notes(g: &Graph) -> Vec<Value> {
    run(g, "MATCH (d:Doc) RETURN d.note ORDER BY d.i").into_iter().map(|r| r[0].clone()).collect()
}

/// Whether `file` holds `needle` anywhere, as bytes.
fn holds(file: &Path, needle: &str) -> bool {
    let b = std::fs::read(file).unwrap_or_default();
    b.windows(needle.len()).any(|w| w == needle.as_bytes())
}

/// The export records the audit trail beside `data` holds, opened under the
/// keys `sec` names.
fn exports_on_the_record(sec: &SecurityConfig, data: &Path) -> Vec<engram_audit::ExportAccess> {
    let keys = sec.keys.clone().expect("keys");
    let ring = engram_server::audit::open_ring(&keys, None).expect("the keystore opens");
    let cipher = engram_audit::KeyRingCipher::existing(ring).expect("the audit key is in it");
    let trail = engram_server::config::beside_data(data, "audit").join("audit.wal");
    let (_, entries, _) = engram_log::Wal::open_anchored(&trail).expect("read the chain");
    entries
        .iter()
        .filter_map(|e| match engram_audit::open_entry(&cipher, e).expect("a record opens").event {
            engram_audit::AuditEvent::Export(x) => Some(*x),
            _ => None,
        })
        .collect()
}

#[test]
fn a_sealed_directory_exports_in_cleartext_with_its_keys_offline() {
    let root = fresh_dir("export");
    let sec = keyed(&root.join("keys"));
    let data = root.join("data");
    let then = {
        let (store, g) = sealed_graph(&sec, &data);
        for i in 0..3 {
            run(&g, &format!("CREATE (:Doc {{i: {i}, note: 'secret-{i}'}})"));
        }
        let then = store.now_ts();
        for i in 3..5 {
            run(&g, &format!("CREATE (:Doc {{i: {i}, note: 'secret-{i}'}})"));
        }
        then
    };
    assert!(data.join(MARKER).is_file(), "the fixture: the directory is encrypted at rest");
    assert!(!holds(&data.join("engram.wal"), "secret-"), "the fixture: the log holds a note in the clear");

    // Without its keys, refused.
    let out = root.join("docs.parquet");
    assert!(
        matches!(export(&data, &out, "Doc", None, None, Format::Parquet), Err(DatasetError::SealedStore)),
        "a sealed directory exported without its keys"
    );
    assert!(!out.exists(), "a refused export writes no file");

    // With them, every note in the clear, in a new file only its owner reads,
    // and the act on the audit trail.
    let r = export_keyed(&data, &out, "Doc", None, None, Format::Parquet, &sec).expect("the key holder's export");
    assert_eq!(r.rows, 5, "{r:?}");
    assert!(r.columns.contains(&"note".to_string()), "{r:?}");
    assert!(holds(&out, "secret-4"), "the export does not hold the notes in the clear");
    assert_eq!(
        engram_keystore::others_with_access(&out).expect("its access"),
        Vec::<String>::new(),
        "the cleartext export may be read by others"
    );
    let plain = root.join("plain");
    std::fs::create_dir_all(&plain).expect("a directory");
    import(&plain, &out, "Doc", true).expect("the export loads");
    let g = Graph::new(Store::open_wal(&plain.join("engram.wal")).expect("open"), Realm(1), Namespace(1));
    let want: Vec<Value> = (0..5).map(|i| Value::Str(format!("secret-{i}"))).collect();
    assert_eq!(notes(&g), want, "the export changed a value");
    drop(g);
    let recorded = exports_on_the_record(&sec, &data);
    assert_eq!(recorded.len(), 1, "the export is not on the audit trail once: {recorded:?}");
    let x = &recorded[0];
    assert_eq!((x.label.0.as_str(), x.rows), ("Doc", 5), "{x:?}");
    assert!(x.to.contains("offline export") && x.to.contains("docs.parquet"), "{x:?}");

    // As of a point in time, the records committed by then.
    let earlier = root.join("earlier.arrow");
    let r = export_keyed(&data, &earlier, "Doc", None, Some(then), Format::ArrowIpc, &sec).expect("as of");
    assert_eq!((r.rows, r.as_of), (3, then), "{r:?}");

    // Never over a file already there, never into the data directory.
    let before = std::fs::read(&out).expect("the export");
    let said = export_keyed(&data, &out, "Doc", None, None, Format::Parquet, &sec).expect_err("an export over a file");
    assert!(said.to_string().contains("never over one"), "refused for something else: {said}");
    assert_eq!(std::fs::read(&out).expect("the export"), before, "a refused export changed the file there");
    let inside = data.join("docs.parquet");
    let said = export_keyed(&data, &inside, "Doc", None, None, Format::Parquet, &sec).expect_err("an export into the data");
    assert!(said.to_string().contains("is inside the data directory"), "refused for something else: {said}");
    assert!(!inside.exists(), "a refused export writes no file");

    // Beside a holder of the keys — a server serving them — refused, and
    // nothing is written.
    let held = engram_server::audit::open_ring(&sec.keys.clone().expect("keys"), Some(&data)).expect("held");
    let beside = root.join("beside.parquet");
    match export_keyed(&data, &beside, "Doc", None, None, Format::Parquet, &sec) {
        Err(e @ DatasetError::Keys(_)) => assert!(e.to_string().contains("stop the server"), "{e}"),
        other => panic!("an export beside the keys' holder ran: {other:?}"),
    }
    assert!(!beside.exists(), "a refused export writes no file");
    drop(held);

    // Its marker deleted, refused with its keys as without them.
    std::fs::remove_file(data.join(MARKER)).expect("the marker deleted");
    match export_keyed(&data, &beside, "Doc", None, None, Format::Parquet, &sec) {
        Err(e @ DatasetError::SealedWithoutMarker { .. }) => assert!(e.to_string().contains(MARKER), "{e}"),
        other => panic!("a sealed directory whose marker was deleted exported: {other:?}"),
    }
    assert!(!beside.exists(), "a refused export writes no file");
    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn an_import_into_a_sealed_directory_seals_what_it_writes() {
    let root = fresh_dir("import");
    let sec = keyed(&root.join("keys"));

    // A dataset of five notes, from a plaintext directory.
    let src = root.join("src");
    std::fs::create_dir_all(&src).expect("a directory");
    {
        let g = Graph::new(Store::open_wal(&src.join("engram.wal")).expect("open"), Realm(1), Namespace(1));
        for i in 0..5 {
            run(&g, &format!("CREATE (:Doc {{i: {i}, note: 'loaded-{i}'}})"));
        }
    }
    let file = root.join("docs.parquet");
    export(&src, &file, "Doc", None, None, Format::Parquet).expect("the dataset");

    // Into a directory encrypted at rest that holds data.
    let data = root.join("data");
    {
        let (_store, g) = sealed_graph(&sec, &data);
        run(&g, "CREATE (:Doc {i: 10, note: 'kept'})");
    }
    assert!(
        matches!(import(&data, &file, "Doc", true), Err(DatasetError::SealedStore)),
        "an import into a sealed directory ran without its keys"
    );
    let r = import_keyed(&data, &file, "Doc", false, &sec).expect("the key holder's import");
    assert_eq!(r.rows, 5, "{r:?}");
    assert!(!holds(&data.join("engram.wal"), "loaded-"), "the import wrote a note in the clear");
    {
        let (_store, g) = sealed_graph(&sec, &data);
        let mut want: Vec<Value> = (0..5).map(|i| Value::Str(format!("loaded-{i}"))).collect();
        want.push(Value::Str("kept".into()));
        assert_eq!(notes(&g), want, "a store opened under the keys does not read what was loaded");
    }

    // Into one that holds no data: encrypted at rest first, as a server's
    // first boot would encrypt it, then sealed into.
    let fresh = root.join("fresh");
    let r = import_keyed(&fresh, &file, "Doc", false, &sec).expect("into a new directory");
    assert_eq!(r.rows, 5, "{r:?}");
    assert!(fresh.join(MARKER).is_file(), "the new directory was not encrypted at rest");
    assert!(!holds(&fresh.join("engram.wal"), "loaded-"), "the import wrote a note in the clear");
    {
        let (_store, g) = sealed_graph(&sec, &fresh);
        let want: Vec<Value> = (0..5).map(|i| Value::Str(format!("loaded-{i}"))).collect();
        assert_eq!(notes(&g), want, "a store opened under the keys does not read what was loaded");
    }

    // Asked for in the clear, a new directory stays in the clear.
    let clear = root.join("clear");
    import_keyed(&clear, &file, "Doc", true, &sec).expect("in the clear");
    assert!(!clear.join(MARKER).exists(), "a directory asked for in the clear was encrypted");
    assert!(holds(&clear.join("engram.wal"), "loaded-"), "the fixture: a plaintext import");

    // Beside a holder of the keys, refused, and nothing is written.
    let wal = data.join("engram.wal");
    let before = std::fs::read(&wal).expect("the log");
    let held = engram_server::audit::open_ring(&sec.keys.clone().expect("keys"), Some(&data)).expect("held");
    match import_keyed(&data, &file, "Doc", false, &sec) {
        Err(DatasetError::Keys(e)) => assert!(e.contains("held by another process"), "{e}"),
        other => panic!("an import beside the keys' holder ran: {other:?}"),
    }
    drop(held);
    assert_eq!(std::fs::read(&wal).expect("the log"), before, "a refused import wrote");

    // A column that does not load is refused before the directory is
    // touched: a new one is not encrypted for nothing.
    let bad = root.join("bad.arrow");
    {
        use arrow_array::{Date32Array, RecordBatch};
        use arrow_schema::{DataType, Field, Schema};
        let schema = Arc::new(Schema::new(vec![Field::new("born", DataType::Date32, false)]));
        let batch = RecordBatch::try_new(Arc::clone(&schema), vec![Arc::new(Date32Array::from(vec![1, 2]))]).expect("a batch");
        let mut w = arrow_ipc::writer::FileWriter::try_new(std::fs::File::create(&bad).expect("create"), &schema).expect("w");
        w.write(&batch).expect("write");
        w.finish().expect("finish");
    }
    let untouched = root.join("untouched");
    assert!(matches!(
        import_keyed(&untouched, &bad, "Doc", false, &sec),
        Err(DatasetError::UnsupportedColumn { .. })
    ));
    assert!(!untouched.join(MARKER).exists(), "a refused import encrypted the directory");

    // Its marker deleted, refused with its keys as without them.
    std::fs::remove_file(data.join(MARKER)).expect("the marker deleted");
    assert!(
        matches!(import_keyed(&data, &file, "Doc", false, &sec), Err(DatasetError::SealedWithoutMarker { .. })),
        "an import into a sealed directory whose marker was deleted ran"
    );
    assert_eq!(std::fs::read(&wal).expect("the log"), before, "a refused import wrote");
    let _ = std::fs::remove_dir_all(&root);
}

/// The server binary's `export` and `import` given `--config FILE` are the
/// key holder's tool the library's and the C API's are (ledger L-1578, the
/// remainder of L-431): the export decrypts a directory encrypted at rest
/// with the keys the file names into a new file only its owner may read, on
/// the audit trail first, and the import seals what it loads. They judged a
/// sealed directory by those keys and refused it all the same. Without
/// `--config` a sealed directory is refused by name, and nothing is written.
#[test]
fn the_server_binarys_export_and_import_open_a_sealed_directory_with_the_configurations_keys() {
    let root = fresh_dir("cli");
    let text = keyed_text(&root.join("keys"));
    let config = root.join("engram.toml");
    std::fs::write(&config, &text).expect("the configuration file");
    let sec = SecurityConfig::parse(&text).expect("the configuration parses");
    let data = root.join("data");
    {
        let (_store, g) = sealed_graph(&sec, &data);
        for i in 0..3 {
            run(&g, &format!("CREATE (:Doc {{i: {i}, note: 'secret-{i}'}})"));
        }
    }
    let bin = env!("CARGO_BIN_EXE_engram-server");
    let tool = |what: &str, file_flag: &str, file: &Path, keys: bool| {
        let mut c = std::process::Command::new(bin);
        c.arg(what).arg("--data-dir").arg(&data).args(["--label", "Doc", file_flag]).arg(file);
        if keys {
            c.arg("--config").arg(&config);
        }
        let out = c.output().expect("run the subcommand");
        let said = format!("{}{}", String::from_utf8_lossy(&out.stdout), String::from_utf8_lossy(&out.stderr));
        (out.status.success(), said)
    };

    // The export: refused without the keys, and in the clear with them.
    let out = root.join("docs.parquet");
    let (done, said) = tool("export", "--out", &out, false);
    assert!(!done && said.contains("encrypted at rest"), "a sealed directory exported without its keys: {said}");
    assert!(!out.exists(), "a refused export writes no file");
    let (done, said) = tool("export", "--out", &out, true);
    assert!(done, "the key holder's export was refused: {said}");
    assert!(said.contains("exported 3 Doc node(s)"), "{said}");
    assert!(holds(&out, "secret-2"), "the export does not hold the notes in the clear");
    assert_eq!(
        engram_keystore::others_with_access(&out).expect("its access"),
        Vec::<String>::new(),
        "the cleartext export may be read by others"
    );
    let recorded = exports_on_the_record(&sec, &data);
    assert_eq!(recorded.len(), 1, "the export is not on the audit trail once: {recorded:?}");

    // The import: a dataset of plaintext notes, refused without the keys and
    // sealed into the directory with them.
    let src = root.join("src");
    std::fs::create_dir_all(&src).expect("a directory");
    {
        let g = Graph::new(Store::open_wal(&src.join("engram.wal")).expect("open"), Realm(1), Namespace(1));
        for i in 3..5 {
            run(&g, &format!("CREATE (:Doc {{i: {i}, note: 'loaded-{i}'}})"));
        }
    }
    let file = root.join("loaded.parquet");
    export(&src, &file, "Doc", None, None, Format::Parquet).expect("the dataset");
    let wal = data.join("engram.wal");
    let before = std::fs::read(&wal).expect("the log");
    let (done, said) = tool("import", "--in", &file, false);
    assert!(!done && said.contains("encrypted at rest"), "an import into a sealed directory ran without its keys: {said}");
    assert_eq!(std::fs::read(&wal).expect("the log"), before, "a refused import wrote");
    let (done, said) = tool("import", "--in", &file, true);
    assert!(done, "the key holder's import was refused: {said}");
    assert!(said.contains("imported 2 Doc node(s)"), "{said}");
    assert!(!holds(&wal, "loaded-"), "the import wrote a note in the clear");
    let (_store, g) = sealed_graph(&sec, &data);
    let want: Vec<Value> = ["secret-0", "secret-1", "secret-2", "loaded-3", "loaded-4"]
        .into_iter()
        .map(|n| Value::Str(n.into()))
        .collect();
    assert_eq!(notes(&g), want, "a store opened under the keys does not read what was loaded");
    drop(g);
    let _ = std::fs::remove_dir_all(&root);
}
