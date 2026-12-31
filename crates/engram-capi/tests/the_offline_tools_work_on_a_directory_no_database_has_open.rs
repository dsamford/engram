//! The operator's tools — backup, verify, restore, export, import, a
//! password's verifier — do through the C ABI what the server binary's
//! subcommands do, and report what they did as a result.
//!
//! # What this guards
//!
//! These functions take paths, and paths through C are where an embedding
//! goes wrong first: bytes with no terminator, a directory with a space in
//! it, an output file's parent. Each tool here is run for real, on a real
//! directory, and its report is read back — and then the thing it claims to
//! have done is checked independently: a restored directory is OPENED and
//! counted, an imported dataset is queried.
//!
//! * A backup taken of a closed database verifies, restores into an empty
//!   directory, and the restored database holds what the original held.
//! * A tool that writes a directory is refused while a database has it
//!   open: two writers on one log interleave it.
//! * A dataset exported is a file that imports back as the same nodes.
//! * A password's verifier is written into the caller's buffer, and a
//!   buffer too small is refused with the size that is needed.

#![allow(unsafe_code)]

mod common;

use std::path::Path;
use std::ptr;

use common::*;
use engram_cypher::Value;

fn path(p: &Path) -> &str {
    p.to_str().expect("a UTF-8 path")
}

/// A tool's one-row report: its columns and values.
fn report(result: u64) -> Vec<(String, Value)> {
    let names = columns(result);
    let mut all = rows(result);
    assert_eq!(all.len(), 1, "a tool reports one row");
    names.into_iter().zip(all.remove(0)).collect()
}

fn field<'a>(report: &'a [(String, Value)], name: &str) -> &'a Value {
    &report.iter().find(|(n, _)| n == name).unwrap_or_else(|| panic!("no `{name}` in {report:?}")).1
}

fn backup(data: &Path, out: &Path) -> Result<u64, Failure> {
    let (data, out) = (path(data), path(out));
    let mut result = 0u64;
    // SAFETY: the paths are live `&str`s, and `result` is a local.
    checked(|e| unsafe { engram_backup(data.as_ptr(), data.len(), out.as_ptr(), out.len(), &mut result, e) })
        .map(|()| result)
}

fn hash(password: &str, buffer: &mut [u8]) -> (Result<(), Failure>, usize) {
    let mut len = usize::MAX;
    // SAFETY: the password is a live `&str`, the buffer a live slice of the
    // capacity given, and `len` a local.
    let hashed = checked(|e| unsafe {
        engram_hash_password(password.as_ptr(), password.len(), buffer.as_mut_ptr(), buffer.len(), &mut len, e)
    });
    (hashed, len)
}

#[test]
fn the_offline_tools_work_on_a_directory_no_database_has_open() {
    let root = scratch_dir("tools");
    let data = root.join("the data");
    let durable = [("storage", "durable"), ("path", path(&data)), ("workers", "2")];

    let db = open(&durable).expect("a durable database");
    let s = session(db).expect("a session");
    exec(s, "UNWIND range(1, 40) AS i CREATE (:Person {name: 'person ' + toString(i), age: 20 + i})").expect("rows");

    let archive = root.join("backups").join("engram.backup");
    std::fs::create_dir_all(archive.parent().expect("a parent")).expect("the backup's directory");

    assert_eq!(close_session(s), 0);
    close(db).expect("the database closes");

    // ── Backup, verify, restore ─────────────────────────────────────────
    let taken = report(backup(&data, &archive).expect("a backup of a closed database"));
    assert!(archive.is_file());
    assert!(matches!(field(&taken, "entries"), Value::Int(n) if *n > 0), "{taken:?}");
    assert!(matches!(field(&taken, "head"), Value::Str(h) if !h.is_empty()), "{taken:?}");

    let archive_path = path(&archive);
    let mut verified = 0u64;
    // SAFETY: the path is a live `&str`, and `verified` is a local.
    checked(|e| unsafe { engram_verify_backup(archive_path.as_ptr(), archive_path.len(), &mut verified, e) })
        .expect("the backup verifies");
    assert_eq!(report(verified), taken, "verifying a backup reports what taking it reported");

    let restored_dir = root.join("restored");
    let restored_path = path(&restored_dir);
    let mut restored = 0u64;
    // SAFETY: the paths are live `&str`s, and `restored` is a local.
    checked(|e| unsafe {
        engram_restore(
            archive_path.as_ptr(),
            archive_path.len(),
            restored_path.as_ptr(),
            restored_path.len(),
            0,
            0,
            &mut restored,
            e,
        )
    })
    .expect("a restore into an empty directory");
    let restored = report(restored);
    assert_eq!(field(&restored, "entries"), field(&taken, "entries"), "every record was restored");
    for row in [&taken, &restored] {
        assert_eq!(field(row, "authenticated"), &Value::Bool(false), "nothing authenticates one in the clear: {row:?}");
        assert_eq!(field(row, "keys_unasked"), &Value::Int(0), "{row:?}");
    }
    assert!(matches!(field(&restored, "wal"), Value::Str(w) if w.contains("engram.wal")), "{restored:?}");

    // The restored directory is a database, holding what the original held.
    let db = open(&[("storage", "durable"), ("path", restored_path), ("workers", "2")]).expect("it opens");
    let s = session(db).expect("a session");
    assert_eq!(count(s, "MATCH (p:Person) RETURN count(p)"), 40);
    assert_eq!(count(s, "MATCH (p:Person) RETURN sum(p.age)"), (21..=60).sum::<i64>());
    assert_eq!(close_session(s), 0);
    close(db).expect("closed");

    // A restore over a directory that holds data is refused.
    let mut again = 0u64;
    // SAFETY: as above.
    let refused = checked(|e| unsafe {
        engram_restore(
            archive_path.as_ptr(),
            archive_path.len(),
            restored_path.as_ptr(),
            restored_path.len(),
            0,
            0,
            &mut again,
            e,
        )
    })
    .expect_err("the directory is not empty");
    assert_eq!(refused.code, code(ErrorCode::Io), "{refused:?}");
    // A backup that is not one is refused too.
    let not_a_backup = root.join("not-a-backup");
    std::fs::write(&not_a_backup, b"this is not a backup").expect("a file");
    let p = path(&not_a_backup);
    // SAFETY: the path is a live `&str`, and `again` is a local.
    assert!(checked(|e| unsafe { engram_verify_backup(p.as_ptr(), p.len(), &mut again, e) }).is_err());

    // ── Export, import ──────────────────────────────────────────────────
    let dataset = root.join("people.parquet");
    let (data_path, dataset_path) = (path(&data), path(&dataset));
    let properties = Writer::new();
    properties.list(2).string("name").string("age");
    let properties = properties.finish();
    let mut exported = 0u64;
    // SAFETY: every path, the label and the properties are live, and
    // `exported` is a local.
    checked(|e| unsafe {
        engram_export(
            data_path.as_ptr(),
            data_path.len(),
            dataset_path.as_ptr(),
            dataset_path.len(),
            "Person".as_ptr(),
            6,
            properties.as_ptr(),
            properties.len(),
            0,
            0,
            ENGRAM_FORMAT_PARQUET,
            &mut exported,
            e,
        )
    })
    .expect("an export");
    let exported = report(exported);
    assert_eq!(field(&exported, "rows"), &Value::Int(40));
    // The columns are a list of names: each node's identity, then the
    // properties that were asked for, in the order they were asked for.
    let Value::List(exported_columns) = field(&exported, "columns") else {
        panic!("the columns are a list: {exported:?}");
    };
    assert!(
        exported_columns.ends_with(&[Value::Str("name".into()), Value::Str("age".into())]),
        "{exported:?}"
    );
    assert!(dataset.is_file());

    // A format that is none is refused before anything is written.
    let other = root.join("people.other");
    let other_path = path(&other);
    // SAFETY: as above.
    let refused = checked(|e| unsafe {
        engram_export(
            data_path.as_ptr(),
            data_path.len(),
            other_path.as_ptr(),
            other_path.len(),
            "Person".as_ptr(),
            6,
            ptr::null(),
            0,
            0,
            0,
            7,
            &mut again,
            e,
        )
    })
    .expect_err("no such format");
    assert_eq!(refused.code, code(ErrorCode::InvalidArgument));
    assert!(!other.exists());

    let imported_dir = root.join("imported");
    let imported_path = path(&imported_dir);
    let import = |plaintext: i32, into: &mut u64| {
        // SAFETY: every path and the label are live, and `into` is a local
        // of the caller.
        checked(|e| unsafe {
            engram_import(
                imported_path.as_ptr(),
                imported_path.len(),
                dataset_path.as_ptr(),
                dataset_path.len(),
                "Imported".as_ptr(),
                8,
                plaintext,
                into,
                e,
            )
        })
    };
    // Into a directory that holds no data yet, the caller has to say the
    // values are meant to be in the clear.
    let mut imported = 0u64;
    import(0, &mut imported).expect_err("a new directory, and nobody said plaintext");
    import(1, &mut imported).expect("an import");
    let imported = report(imported);
    assert_eq!(field(&imported, "rows"), &Value::Int(40));

    let db = open(&[("storage", "durable"), ("path", imported_path), ("workers", "2")]).expect("it opens");
    let s = session(db).expect("a session");
    assert_eq!(count(s, "MATCH (p:Imported) RETURN count(p)"), 40);
    assert_eq!(count(s, "MATCH (p:Imported) RETURN sum(p.age)"), (21..=60).sum::<i64>());
    assert_eq!(count(s, "MATCH (p:Imported {name: 'person 7'}) RETURN p.age"), 27);
    assert_eq!(close_session(s), 0);
    close(db).expect("closed");

    // A tool that WRITES a directory takes its lock, and is refused while a
    // database has it open: nothing of the import is there afterwards.
    let db = open(&durable).expect("the original opens again");
    let mut refused_import = 0u64;
    // SAFETY: every path and the label are live, and the result is a local.
    let refused = checked(|e| unsafe {
        engram_import(
            data_path.as_ptr(),
            data_path.len(),
            dataset_path.as_ptr(),
            dataset_path.len(),
            "Imported".as_ptr(),
            8,
            1,
            &mut refused_import,
            e,
        )
    })
    .expect_err("the directory is a running database's");
    assert_eq!(refused.category, ENGRAM_CATEGORY_DATABASE, "{refused:?}");
    let s = session(db).expect("a session");
    assert_eq!(count(s, "MATCH (p:Imported) RETURN count(p)"), 0, "an import wrote under a running database");
    assert_eq!(count(s, "MATCH (p:Person) RETURN count(p)"), 40);
    assert_eq!(close_session(s), 0);
    close(db).expect("closed");

    // ── A password's verifier ───────────────────────────────────────────
    let mut buffer = [0xAAu8; 256];
    let (hashed, len) = hash("correct horse", &mut buffer);
    hashed.expect("a verifier");
    let verifier = std::str::from_utf8(&buffer[..len]).expect("a verifier is text");
    assert!(verifier.starts_with("$argon2id$"), "{verifier}");
    assert_eq!(buffer[len], 0, "the verifier has a NUL after it");
    assert!(buffer[len + 1..].iter().all(|b| *b == 0xAA), "the call wrote past what it said it wrote");
    let first = verifier.to_string();
    // A fresh salt every time.
    let (hashed, _) = hash("correct horse", &mut buffer);
    hashed.expect("again");
    assert_ne!(std::str::from_utf8(&buffer[..len]).expect("text"), first);

    // A buffer too small: refused, untouched, and told what is needed.
    let mut small = [0xAAu8; 16];
    let (refused, needed) = hash("correct horse", &mut small);
    assert_eq!(refused.expect_err("sixteen bytes is not enough").code, code(ErrorCode::InvalidArgument));
    assert_eq!(needed, len, "the length needed is reported even when the buffer is too small");
    assert!(small.iter().all(|b| *b == 0xAA), "a refused call wrote into the buffer");
    // Exactly the length, with no room for the NUL, is too small as well.
    let mut exact = vec![0xAAu8; len];
    assert!(hash("correct horse", &mut exact).0.is_err());
    let mut enough = vec![0xAAu8; len + 1];
    hash("correct horse", &mut enough).0.expect("one more byte is enough");
    // An empty password is refused.
    let (refused, _) = hash("", &mut buffer);
    assert_eq!(refused.expect_err("an empty password").code, code(ErrorCode::InvalidArgument));

    assert_eq!(live_handles(), 0);
    let _ = std::fs::remove_dir_all(&root);
}
