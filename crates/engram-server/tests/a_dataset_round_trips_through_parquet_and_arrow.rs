//! Datasets (the remediation plan's A7): a label's nodes out as Parquet or
//! Arrow IPC, and back in, durably.
//!
//! * the columns carry the inferred types — an embedding as
//!   `FixedSizeList<Float32>`, a ragged list as `List<Float64>` — and a missing
//!   property is a null;
//! * export → import round-trips every value, through both formats;
//! * `--as-of` exports the graph as it stood at a commit timestamp;
//! * export leaves the live log untouched;
//! * import refuses an unsupported column before writing anything, and
//!   refuses while the directory is locked.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use arrow_array::cast::AsArray;
use arrow_array::{Array, ArrayRef, Date32Array, Int64Array, RecordBatch};
use arrow_schema::{DataType, Field, Schema};
use engram_cypher::{Value, parse_any};
use engram_graph::{Graph, run_stmt};
use engram_key::{Namespace, Realm};
use engram_server::at_rest::MARKER;
use engram_server::dataset::{DatasetError, Format, export, import};
use engram_store::Store;

fn fresh_dir(tag: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!(
        "engram-dataset-test-{tag}-{}-{}",
        std::process::id(),
        std::thread::current().name().unwrap_or("t").replace("::", "-")
    ));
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

fn open(dir: &Path) -> (Store, Graph) {
    let store = Store::open_wal(&dir.join("engram.wal")).expect("open");
    let g = Graph::new(store.clone(), Realm(1), Namespace(1));
    (store, g)
}

/// Every Doc as a map, by `i`, for a comparison that ignores node ids.
fn docs(g: &Graph) -> Vec<Value> {
    run(g, "MATCH (d:Doc) RETURN properties(d) AS p ORDER BY d.i")
        .into_iter()
        .map(|r| r[0].clone())
        .collect()
}

fn populate(g: &Graph) {
    for i in 0..20 {
        // Values exact in f32, so an embedding survives Float32 unchanged.
        let e = format!("[{}.0, 0.5, -0.25, {}.0]", i % 4, i % 3);
        let tags = match i % 3 {
            0 => "[1.0]".to_string(),
            1 => "[1.0, 2.0]".to_string(),
            _ => "[1.0, 2.0, 3.0]".to_string(),
        };
        let extra = if i % 5 == 0 { ", note: 'fifth'" } else { "" };
        run(
            g,
            &format!(
                "CREATE (:Doc {{i: {i}, score: {i}.5, title: 'doc {i}', flag: {}, embedding: {e}, \
                 tags: {tags}{extra}}})",
                i % 2 == 0
            ),
        );
    }
    run(g, "CREATE (:Other {i: 999})");
}

fn read_parquet(path: &Path) -> Vec<RecordBatch> {
    let file = std::fs::File::open(path).expect("open");
    parquet::arrow::arrow_reader::ParquetRecordBatchReaderBuilder::try_new(file)
        .expect("a parquet file")
        .build()
        .expect("a reader")
        .map(|b| b.expect("a batch"))
        .collect()
}

#[test]
fn an_export_carries_the_inferred_column_types() {
    let (src, out) = (fresh_dir("types-src"), fresh_dir("types-out"));
    let (_s, g) = open(&src);
    populate(&g);
    let file = out.join("docs.parquet");
    let r = export(&src, &file, "Doc", None, None, Format::Parquet).expect("export");
    assert_eq!(r.rows, 20);
    let batches = read_parquet(&file);
    let schema = batches[0].schema();
    let ty = |n: &str| schema.field_with_name(n).expect(n).data_type().clone();
    assert_eq!(ty("id"), DataType::UInt64);
    assert_eq!(ty("element_id"), DataType::Utf8);
    assert_eq!(ty("i"), DataType::Int64);
    assert_eq!(ty("score"), DataType::Float64);
    assert_eq!(ty("title"), DataType::Utf8);
    assert_eq!(ty("flag"), DataType::Boolean);
    assert!(
        matches!(ty("embedding"), DataType::FixedSizeList(f, 4) if *f.data_type() == DataType::Float32),
        "{:?}",
        ty("embedding")
    );
    assert!(matches!(ty("tags"), DataType::List(f) if *f.data_type() == DataType::Float64));
    // `note` is on every fifth node: a null elsewhere.
    let note = batches[0].column(schema.index_of("note").expect("note"));
    assert_eq!(note.null_count(), 16);
    let total: usize = batches.iter().map(RecordBatch::num_rows).sum();
    assert_eq!(total, 20, "only the label's nodes");
    let emb = batches[0].column(schema.index_of("embedding").expect("embedding")).as_fixed_size_list();
    let first = emb.value(0);
    let first = first.as_primitive::<arrow_array::types::Float32Type>();
    assert_eq!(first.values().to_vec(), vec![0.0f32, 0.5, -0.25, 0.0]);
    for d in [src, out] {
        let _ = std::fs::remove_dir_all(d);
    }
}

#[test]
fn export_then_import_round_trips_through_both_formats() {
    let src = fresh_dir("rt-src");
    let (_s, g) = open(&src);
    populate(&g);
    let want = docs(&g);
    for (format, name) in [(Format::Parquet, "docs.parquet"), (Format::ArrowIpc, "docs.arrow")] {
        let files = fresh_dir(&format!("rt-files-{name}"));
        let dest = fresh_dir(&format!("rt-dest-{name}"));
        let file = files.join(name);
        export(&src, &file, "Doc", None, None, format).expect("export");
        let r = import(&dest, &file, "Doc", true).expect("import");
        assert_eq!(r.rows, 20);
        assert!(!r.columns.contains(&"id".to_string()), "a node id names another store's node");
        let (_s2, g2) = open(&dest);
        assert_eq!(docs(&g2), want, "{name}: every value round-trips");
        for d in [files, dest] {
            let _ = std::fs::remove_dir_all(d);
        }
    }
    let _ = std::fs::remove_dir_all(src);
}

/// A dataset begins with an `id` and an `element_id` column of each node's
/// own, so a property of either name would be a second column of it: one is
/// refused by name — every node of the label carrying it, some of them, or
/// `--props` naming it — in both formats, with nothing written. Left out,
/// the rest of the label exports and loads.
#[test]
fn a_property_named_id_is_refused_by_name_and_the_rest_round_trips() {
    let (src, out) = (fresh_dir("idprop-src"), fresh_dir("idprop-out"));
    let (_s, g) = open(&src);
    run(
        &g,
        "CREATE (:Every {id: 1, name: 'a'}), (:Every {id: 2, name: 'b'}), (:Some {id: 1, name: 'c'}), \
         (:Some {name: 'd'}), (:Element {element_id: 'x', name: 'e'})",
    );
    let named = ["name".to_string(), "id".to_string()];
    for (label, props, prop) in [
        ("Every", None, "`id`"),
        ("Some", None, "`id`"),
        ("Element", None, "`element_id`"),
        ("Element", Some(&named[..]), "`id`"),
    ] {
        for (format, name) in [(Format::Parquet, "x.parquet"), (Format::ArrowIpc, "x.arrow")] {
            let file = out.join(name);
            match export(&src, &file, label, props, None, format) {
                Err(e @ DatasetError::ReservedColumn { .. }) => {
                    assert!(e.to_string().contains(prop) && e.to_string().contains("--props"), "{label}: {e}")
                }
                Ok(r) => panic!("{label} exported a property named {prop} beside the node's own: {:?}", r.columns),
                Err(e) => panic!("{label}: a property named {prop} is refused by name, not as {e:?}"),
            }
            assert!(!file.exists(), "a refused export wrote {name}");
        }
    }
    let file = out.join("names.parquet");
    let r = export(&src, &file, "Every", Some(&["name".to_string()]), None, Format::Parquet).expect("export");
    assert_eq!(r.columns, ["id", "element_id", "labels", "name"]);
    let dest = fresh_dir("idprop-dest");
    let r = import(&dest, &file, "Every", true).expect("import");
    assert_eq!((r.rows, r.columns), (2, vec!["name".to_string()]));
    let (_s2, g2) = open(&dest);
    assert_eq!(
        run(&g2, "MATCH (n:Every) RETURN n.name AS name ORDER BY name"),
        vec![vec![Value::Str("a".into())], vec![Value::Str("b".into())]]
    );
    for d in [src, out, dest] {
        let _ = std::fs::remove_dir_all(d);
    }
}

#[test]
fn an_export_as_of_is_the_graph_as_it_stood_and_the_live_log_is_untouched() {
    let (src, out) = (fresh_dir("asof-src"), fresh_dir("asof-out"));
    let (store, g) = open(&src);
    populate(&g);
    let ts = store.now_ts();
    let then = docs(&g);
    run(&g, "MATCH (d:Doc) WHERE d.i < 10 DETACH DELETE d");
    run(&g, "MATCH (d:Doc) SET d.title = 'changed'");
    let wal = src.join("engram.wal");
    let before = std::fs::read(&wal).expect("read");
    let file = out.join("then.parquet");
    let r = export(&src, &file, "Doc", None, Some(ts), Format::Parquet).expect("export");
    assert_eq!(r.rows, 20);
    assert_eq!(r.as_of, ts);
    assert_eq!(std::fs::read(&wal).expect("read"), before, "export only reads the log");
    let dest = fresh_dir("asof-dest");
    import(&dest, &file, "Doc", true).expect("import");
    let (_s2, g2) = open(&dest);
    assert_eq!(docs(&g2), then);
    // --props narrows the columns.
    let narrow = out.join("narrow.parquet");
    let r = export(&src, &narrow, "Doc", Some(&["i".to_string(), "embedding".to_string()]), None, Format::Parquet)
        .expect("export");
    assert_eq!(r.columns, ["id", "element_id", "labels", "i", "embedding"]);
    assert_eq!(r.rows, 10);
    for d in [src, out, dest] {
        let _ = std::fs::remove_dir_all(d);
    }
}

/// A node whose record cannot be read makes an export that is not whole, and
/// the export says so: it fails naming the node, in either format, and
/// writes no file a reader would take for every node of the label. Skipping
/// the node would write one that looks complete and is not.
#[test]
fn an_export_names_the_node_it_could_not_read_and_leaves_no_file() {
    use engram_key::{KeyPrefix, Kind, Partition};
    let (src, out) = (fresh_dir("damaged-src"), fresh_dir("damaged-out"));
    let (store, g) = open(&src);
    populate(&g);
    let damaged = match &run(&g, "MATCH (d:Doc {i: 7}) RETURN id(d)")[..] {
        [row] => match row[..] {
            [Value::Int(id)] => id as u64,
            _ => panic!("an id: {row:?}"),
        },
        rows => panic!("one node: {rows:?}"),
    };
    // Its record replaced by bytes that are no node's, through the store's
    // own write path: the log takes the write whole and its check passes, so
    // only the read of that one node fails. The label still counts it.
    let nodes = KeyPrefix {
        realm: Realm(1),
        namespace: Namespace(1),
        kind: Kind::NODE,
        partition: Partition(0),
    };
    store
        .put(&nodes, &damaged.to_be_bytes(), engram_store::StoredValue::Plain(vec![0xFF; 7]))
        .expect("the damaged record is written");
    drop(g);
    drop(store);
    for (format, name) in [(Format::Parquet, "docs.parquet"), (Format::ArrowIpc, "docs.arrow")] {
        let file = out.join(name);
        let e = export(&src, &file, "Doc", None, None, format)
            .expect_err("an export of a label one of whose nodes cannot be read");
        assert!(matches!(e, DatasetError::Store(_)), "{name}: {e:?}");
        assert!(e.to_string().contains(&format!("node {damaged} could not be read")), "{name}: the refusal names the node: {e}");
        assert!(!file.exists(), "{name}: a failed export left a file a reader would take for the whole label");
    }
    // The control: the directory's log reads, and another label exports, so
    // what failed is that one node.
    let other = out.join("other.parquet");
    assert_eq!(export(&src, &other, "Other", None, None, Format::Parquet).expect("another label exports").rows, 1);
    for d in [src, out] {
        let _ = std::fs::remove_dir_all(d);
    }
}

/// A history purge rewrites a data directory's log to what its store still
/// holds, and beneath the floor it writes in the header the log keeps only
/// the newest version of each key. An export as of a moment below the floor
/// would be no moment the directory saw, so it is refused, naming the floor;
/// one at the floor is the graph as it stands (the lane review of
/// NEW-8+L10). A directory that does not seal at rest reaches this too: a
/// column shred or a constraint's keying asks for the purge.
#[test]
fn an_export_beneath_a_purged_logs_history_floor_is_refused_and_one_at_it_is_the_graph() {
    let (src, out) = (fresh_dir("floor-src"), fresh_dir("floor-out"));
    let (store, g) = open(&src);
    populate(&g);
    let before = store.now_ts();
    run(&g, "MATCH (d:Doc) SET d.title = 'changed'");
    store.seal();
    store.compact_all();
    store
        .purge_log_history()
        .expect("the log is rewritten")
        .expect("the superseded titles to drop");
    let floor = store.log_history_floor();
    assert!(floor > before, "the premise: the floor is above the moment before the update: {floor} <= {before}");

    let beneath = out.join("beneath.parquet");
    let refused = export(&src, &beneath, "Doc", None, Some(before), Format::Parquet)
        .expect_err("an export beneath the log's history floor ran");
    assert!(refused.to_string().contains(&format!("history floor, {floor}")), "the refusal names no floor: {refused}");
    assert!(!beneath.exists(), "a refused export wrote its file");

    let at = out.join("at.parquet");
    let r = export(&src, &at, "Doc", None, Some(floor), Format::Parquet).expect("an export at the floor");
    assert_eq!((r.rows, r.as_of), (20, floor));
    let dest = fresh_dir("floor-dest");
    import(&dest, &at, "Doc", true).expect("import");
    let (_s2, g2) = open(&dest);
    assert_eq!(docs(&g2), docs(&g), "an export at the floor is the graph as it stands");
    for d in [src, out, dest] {
        let _ = std::fs::remove_dir_all(d);
    }
}

#[test]
fn import_refuses_an_unsupported_column_before_writing_and_while_locked() {
    let (files, dest) = (fresh_dir("bad-files"), fresh_dir("bad-dest"));
    // A Date32 column: no Cypher value type loads from it here.
    let schema = Arc::new(Schema::new(vec![
        Field::new("i", DataType::Int64, true),
        Field::new("born", DataType::Date32, true),
    ]));
    let cols: Vec<ArrayRef> = vec![
        Arc::new(Int64Array::from(vec![1, 2])),
        Arc::new(Date32Array::from(vec![10_000, 10_001])),
    ];
    let batch = RecordBatch::try_new(Arc::clone(&schema), cols).expect("batch");
    let file = files.join("dates.parquet");
    let f = std::fs::File::create(&file).expect("create");
    let mut w = parquet::arrow::ArrowWriter::try_new(f, schema, None).expect("writer");
    w.write(&batch).expect("write");
    w.close().expect("close");
    match import(&dest, &file, "Person", true) {
        Err(e @ DatasetError::UnsupportedColumn { .. }) => {
            assert!(e.to_string().contains("born"), "{e}");
        }
        other => panic!("an unsupported column must be refused: {other:?}"),
    }
    let (_s, g) = open(&dest);
    assert_eq!(run(&g, "MATCH (n) RETURN count(n) AS n"), vec![vec![Value::Int(0)]], "nothing written");
    drop(g);
    drop(_s);

    // While another holds the directory's lock, import refuses.
    let lock = engram_store::dirlock::DirLock::acquire(&dest, "a running server").expect("lock");
    let e = import(&dest, &file, "Person", true).expect_err("locked");
    assert!(matches!(e, DatasetError::Store(_)), "{e:?}");
    drop(lock);
    for d in [files, dest] {
        let _ = std::fs::remove_dir_all(d);
    }
}

/// A data directory encrypted at rest is refused both ways, before anything is
/// read or written: an export would write its values in the clear beside it,
/// and an import would put plaintext into it. The same directory without its
/// marker exports, so the refusal is the marker's and nothing else's.
#[test]
fn a_directory_encrypted_at_rest_is_refused_for_export_and_import() {
    let src = fresh_dir("sealed-src");
    let (_s, g) = open(&src);
    populate(&g);
    let files = fresh_dir("sealed-files");
    let file = files.join("docs.parquet");
    export(&src, &file, "Doc", None, None, Format::Parquet).expect("the unmarked directory exports");
    std::fs::write(src.join(engram_server::at_rest::MARKER), b"sealed
").expect("marker");
    let out = files.join("again.parquet");
    assert!(
        matches!(export(&src, &out, "Doc", None, None, Format::Parquet), Err(DatasetError::SealedStore)),
        "an export of a sealed directory must be refused"
    );
    assert!(!out.exists(), "a refused export writes no file");
    let dest = fresh_dir("sealed-dest");
    std::fs::write(dest.join(engram_server::at_rest::MARKER), b"sealed
").expect("marker");
    assert!(
        matches!(import(&dest, &file, "Doc", true), Err(DatasetError::SealedStore)),
        "an import into a sealed directory must be refused"
    );
    assert!(!dest.join("engram.wal").exists(), "a refused import writes nothing");
    for d in [src, files, dest] {
        let _ = std::fs::remove_dir_all(d);
    }
}

/// A directory holding no data is one a server would encrypt at rest by
/// default, and an import writes in the clear (the rev 275 review): it is
/// refused, writing nothing, unless the caller accepts a plaintext directory.
/// A directory that already holds plaintext takes an import as before.
#[test]
fn an_import_into_a_directory_holding_no_data_needs_plaintext_accepted() {
    let src = fresh_dir("fresh-src");
    let (_s, g) = open(&src);
    populate(&g);
    let files = fresh_dir("fresh-files");
    let file = files.join("docs.parquet");
    export(&src, &file, "Doc", None, None, Format::Parquet).expect("export");
    let dest = fresh_dir("fresh-dest");
    match import(&dest, &file, "Doc", false) {
        Err(e @ DatasetError::FreshStoreWouldBeSealed) => assert!(e.to_string().contains("--plaintext"), "{e}"),
        other => panic!("an import into a directory holding no data must be refused: {other:?}"),
    }
    assert!(!engram_server::at_rest::holds_data(&dest), "a refused import writes nothing");
    assert_eq!(import(&dest, &file, "Doc", true).expect("accepted").rows, 20);
    // It holds plaintext now: a second import needs nothing accepted.
    assert_eq!(import(&dest, &file, "Doc", false).expect("into plaintext").rows, 20);
    for d in [src, files, dest] {
        let _ = std::fs::remove_dir_all(d);
    }
}

/// A data directory a server's first boot encrypted at rest, `root/data`, its
/// keys generated beside it in `root/data.keys` as that boot generates them,
/// and, with `value`, one value sealed into its log.
fn sealed_directory(root: &Path, value: bool) -> PathBuf {
    use engram_key::{KeyPrefix, Kind, Partition};
    let data = root.join("data");
    std::fs::create_dir_all(&data).expect("dir");
    let sec = engram_server::config::SecurityConfig::parse("[auth]\nmode = \"off\"\n").expect("parses");
    let ar = engram_server::at_rest::prepare(&sec, &data).expect("a first boot").at_rest.expect("encrypted");
    if value {
        let s = Store::open_wal_with(&data.join("engram.wal"), Some(Arc::clone(&ar))).expect("open sealed");
        let px = KeyPrefix {
            realm: Realm(1),
            namespace: Namespace(1),
            kind: Kind::NODE,
            partition: Partition(1),
        };
        s.put(&px, b"k", engram_store::StoredValue::Plain(b"sealed at rest".to_vec())).expect("put");
    }
    // The key table is one process's at a time: the boot is over.
    drop(ar);
    assert!(data.join(MARKER).exists(), "the first boot marked it");
    std::fs::remove_file(data.join(MARKER)).expect("the marker deleted");
    data
}

/// Refused, by name, as a directory encrypted at rest whose marker is gone,
/// for what `shows` says of it.
fn refused_as_unmarked(e: DatasetError, shows: &str) {
    let said = e.to_string();
    assert!(
        matches!(e, DatasetError::SealedWithoutMarker { .. }) && said.contains(MARKER) && said.contains(shows),
        "refused, but not by name — the marker gone, and {shows:?} showing it encrypted: {e:?}"
    );
}

/// The marker that says a directory is encrypted at rest is a file anyone who
/// can write the directory can delete. With it gone, an export of a sealed
/// directory was refused only when the log's replay without keys failed, as a
/// store error. The key table beside its keys records the directory, so the
/// export is refused by name before anything is read or written; and a copy
/// moved to another path, which the table records by its old one, is refused
/// by what its own files show.
#[test]
fn a_dataset_export_of_a_sealed_directory_whose_marker_was_deleted_is_refused_by_name() {
    let root = fresh_dir("unmarked-export");
    let data = sealed_directory(&root, true);
    let out = root.join("docs.parquet");
    refused_as_unmarked(
        export(&data, &out, "Doc", None, None, Format::Parquet).expect_err("a sealed directory exported"),
        "key table",
    );
    assert!(!out.exists(), "a refused export writes no file");

    let moved = root.join("moved");
    std::fs::create_dir_all(&moved).expect("dir");
    for e in std::fs::read_dir(&data).expect("the directory").flatten() {
        if e.file_type().expect("type").is_file() {
            std::fs::copy(e.path(), moved.join(e.file_name())).expect("copy");
        }
    }
    refused_as_unmarked(
        export(&moved, &out, "Doc", None, None, Format::Parquet).expect_err("a moved sealed directory exported"),
        "its write-ahead log",
    );
    assert!(!out.exists(), "a refused export writes no file");
    let _ = std::fs::remove_dir_all(root);
}

/// The import twin: a sealed directory whose marker was deleted is refused by
/// name, and nothing is written into it.
#[test]
fn a_dataset_import_into_a_sealed_directory_whose_marker_was_deleted_is_refused_by_name() {
    let src = fresh_dir("unmarked-import-src");
    let (_s, g) = open(&src);
    populate(&g);
    let root = fresh_dir("unmarked-import");
    let file = root.join("docs.parquet");
    export(&src, &file, "Doc", None, None, Format::Parquet).expect("a plaintext directory exports");
    let data = sealed_directory(&root, true);
    let wal = data.join("engram.wal");
    let before = std::fs::read(&wal).expect("the log");
    refused_as_unmarked(
        import(&data, &file, "Doc", true).expect_err("an import into a sealed directory ran"),
        "key table",
    );
    assert_eq!(std::fs::read(&wal).expect("the log"), before, "a refused import writes nothing");
    for d in [src, root] {
        let _ = std::fs::remove_dir_all(d);
    }
}

/// Keys configured away from the directory (`--config`'s `[keys]`) keep the
/// key table that records it. A sealed directory that holds nothing yet, its
/// marker gone, shows nothing in its files, and is told by that table: export
/// and import given those keys refuse it by name, the table named, and the
/// import writes nothing.
#[test]
fn a_sealed_directory_whose_keys_are_kept_elsewhere_is_judged_by_their_key_table() {
    use engram_server::dataset::{export_with, import_with};
    let src = fresh_dir("elsewhere-src");
    let (_s, g) = open(&src);
    populate(&g);
    let root = fresh_dir("elsewhere");
    let file = root.join("docs.parquet");
    export(&src, &file, "Doc", None, None, Format::Parquet).expect("a plaintext directory exports");
    let data = sealed_directory(&root, false);
    let elsewhere = root.join("keys-elsewhere");
    std::fs::rename(root.join("data.keys"), &elsewhere).expect("the keys moved");
    let keys = engram_server::config::KeySettings {
        keystore: elsewhere.join("keystore"),
        ..engram_server::at_rest::default_keys(&data)
    };
    let table = elsewhere.join("keystore.table").display().to_string();
    let out = root.join("out.parquet");
    refused_as_unmarked(
        export_with(&data, &out, "Doc", None, None, Format::Parquet, Some(&keys)).expect_err("exported"),
        &table,
    );
    assert!(!out.exists(), "a refused export writes no file");
    refused_as_unmarked(import_with(&data, &file, "Doc", true, Some(&keys)).expect_err("imported"), &table);
    assert!(!data.join("engram.wal").exists(), "a refused import writes nothing");
    for d in [src, root] {
        let _ = std::fs::remove_dir_all(d);
    }
}

/// An opt-in to encryption at rest that a crash interrupted: the boot
/// recorded the opt-in begun in the key table, the store adopted what the
/// directory held — a keyed beacon in its log — and the boot stopped before
/// it wrote the marker. No marker was deleted, and the next server boot on
/// the directory finishes the opt-in. Export and import refuse it by name as
/// what it is and say to start the server on it, not to put a marker back,
/// and the import writes nothing.
#[test]
fn a_dataset_tool_refuses_a_directory_whose_opt_in_was_interrupted_and_says_so() {
    let root = fresh_dir("optin-interrupted");
    let data = root.join("data");
    std::fs::create_dir_all(&data).expect("dir");
    {
        let (_s, g) = open(&data);
        populate(&g);
    }
    let file = root.join("docs.parquet");
    export(&data, &file, "Doc", None, None, Format::Parquet).expect("the plaintext directory exports");
    let sec = engram_server::config::SecurityConfig::parse("[auth]\nmode = \"off\"\n[encryption]\nat_rest = true\n")
        .expect("parses");
    let ar = engram_server::at_rest::prepare(&sec, &data).expect("an opt-in").at_rest.expect("encrypted");
    assert!(ar.opting_in(), "an opt-in adopts what the directory holds");
    // The crash: the adoption is durable, and the marker never written.
    drop(Store::open_wal_with(&data.join("engram.wal"), Some(Arc::clone(&ar))).expect("adopted"));
    drop(ar);
    assert!(!data.join(MARKER).exists(), "the interrupted opt-in wrote no marker");
    let refused_as_interrupted = |e: DatasetError| {
        let said = e.to_string();
        assert!(
            matches!(e, DatasetError::OptInUnfinished { .. })
                && said.contains("opt-in to encryption at rest was begun and not finished")
                && said.contains("start the server on it")
                && !said.contains("marker was deleted")
                && !said.contains("Put the marker back"),
            "refused, but not as an opt-in begun and not finished: {e:?}"
        );
    };
    let out = root.join("out.parquet");
    refused_as_interrupted(export(&data, &out, "Doc", None, None, Format::Parquet).expect_err("exported"));
    assert!(!out.exists(), "a refused export writes no file");
    let wal = data.join("engram.wal");
    let before = std::fs::read(&wal).expect("the log");
    refused_as_interrupted(import(&data, &file, "Doc", true).expect_err("imported"));
    assert_eq!(std::fs::read(&wal).expect("the log"), before, "a refused import writes nothing");
    let _ = std::fs::remove_dir_all(root);
}

/// The `export` and `import` subcommands, run as an operator runs them: the
/// binary writes a label's nodes to a Parquet file, says how many, and loads
/// them into a new directory, which then holds what the first one held.
#[test]
fn the_export_and_import_subcommands_round_trip_a_label() {
    let (src, files, dest) = (fresh_dir("cli-src"), fresh_dir("cli-files"), fresh_dir("cli-dest"));
    let want = {
        let (_s, g) = open(&src);
        populate(&g);
        docs(&g)
    };
    let file = files.join("docs.parquet");
    let bin = env!("CARGO_BIN_EXE_engram-server");
    let out = std::process::Command::new(bin)
        .arg("export")
        .arg("--data-dir")
        .arg(&src)
        .args(["--label", "Doc", "--out"])
        .arg(&file)
        .output()
        .expect("run the export subcommand");
    let said = String::from_utf8_lossy(&out.stdout);
    assert!(out.status.success(), "export: {said}{}", String::from_utf8_lossy(&out.stderr));
    assert!(said.contains("exported 20 Doc node(s)"), "{said}");
    let out = std::process::Command::new(bin)
        .arg("import")
        .arg("--data-dir")
        .arg(&dest)
        .args(["--plaintext", "--label", "Doc", "--in"])
        .arg(&file)
        .output()
        .expect("run the import subcommand");
    let said = String::from_utf8_lossy(&out.stdout);
    assert!(out.status.success(), "import: {said}{}", String::from_utf8_lossy(&out.stderr));
    assert!(said.contains("imported 20 Doc node(s)"), "{said}");
    let (_s, g) = open(&dest);
    assert_eq!(docs(&g), want, "the binary's round trip changed a value");
    drop(g);
    for d in [src, files, dest] {
        let _ = std::fs::remove_dir_all(d);
    }
}
