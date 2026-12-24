//! A key holder exports and imports through C (the owner's rule that a key
//! holder keeps a cleartext export; remediation plan L-1340):
//! `engram_export_with` and `engram_import_with` take options, judge a
//! directory by the keys its security configuration names, and open one
//! encrypted at rest with them.
//!
//! # What this guards
//!
//! * A directory encrypted at rest round-trips: the keyed export writes its
//!   values in the clear, and the keyed import seals them into a new
//!   directory — encrypted at rest first, as a database's first open of it
//!   would encrypt it — and back into the sealed one, where a database
//!   opened with the options reads every one.
//! * A directory is known to be encrypted at rest by its marker, a file anyone
//!   who can write the directory can delete. Without it, what says so is the
//!   key table its keys are kept in — and when the configuration keeps them
//!   away from the directory, that table is not the one generated beside it,
//!   which is the only one `engram_export` and `engram_import` can read. A
//!   directory a first boot under those keys recorded sealed, and that holds
//!   nothing yet, shows nothing in its own files: only the configured table
//!   tells it apart, and the keyed export and import refuse it by name,
//!   naming that table, and write nothing.
//! * A plaintext directory exports under the same options, and a dataset
//!   imports into a new directory said to be plaintext as the plain import
//!   loads it, where a database reads it back.
//! * Options that would not read the configuration they were given are
//!   refused before anything is judged or written, as an open refuses them.

#![allow(unsafe_code)]

mod common;

use std::path::Path;

use common::*;
use engram_cypher::Value;

fn path(p: &Path) -> &str {
    p.to_str().expect("a UTF-8 path")
}

/// A tool's one-row report, read and freed ([`rows`] frees it).
fn report(result: u64) -> Vec<(String, Value)> {
    let names = columns(result);
    let mut all = rows(result);
    assert_eq!(all.len(), 1, "a tool reports one row");
    names.into_iter().zip(all.remove(0)).collect()
}

fn rows_of(report: &[(String, Value)]) -> &Value {
    &report.iter().find(|(n, _)| n == "rows").unwrap_or_else(|| panic!("no `rows` in {report:?}")).1
}

/// `engram_export_with`: every property of `label`'s nodes, as Parquet.
fn export_with(options: u64, data: &Path, out: &Path, label: &str) -> Result<u64, Failure> {
    let (data, out) = (path(data), path(out));
    let mut result = 0u64;
    // SAFETY: every path and the label are live `&str`s, no properties are
    // passed, and `result` is a local.
    checked(|e| unsafe {
        engram_export_with(
            options,
            data.as_ptr(),
            data.len(),
            out.as_ptr(),
            out.len(),
            label.as_ptr(),
            label.len(),
            std::ptr::null(),
            0,
            0,
            0,
            ENGRAM_FORMAT_PARQUET,
            &mut result,
            e,
        )
    })
    .map(|()| result)
}

/// `engram_import_with`.
fn import_with(options: u64, data: &Path, input: &Path, label: &str, plaintext: bool) -> Result<u64, Failure> {
    let (data, input) = (path(data), path(input));
    let mut result = 0u64;
    // SAFETY: every path and the label are live `&str`s, and `result` is a
    // local.
    checked(|e| unsafe {
        engram_import_with(
            options,
            data.as_ptr(),
            data.len(),
            input.as_ptr(),
            input.len(),
            label.as_ptr(),
            label.len(),
            i32::from(plaintext),
            &mut result,
            e,
        )
    })
    .map(|()| result)
}

fn free_options(options: u64) {
    // SAFETY: `options` is an options handle this test made.
    assert_eq!(unsafe { engram_options_free(options) }, 0);
}

#[test]
fn the_offline_tools_judge_a_directory_by_the_keys_the_options_name() {
    let root = scratch_dir("keyed-tools");

    // A plaintext directory, and its nodes exported as a dataset.
    let plain = root.join("plain");
    let db = open(&[("storage", "durable"), ("path", path(&plain)), ("workers", "2")]).expect("a durable database");
    let s = session(db).expect("a session");
    exec(s, "UNWIND range(1, 5) AS i CREATE (:Doc {i: i})").expect("rows");
    assert_eq!(close_session(s), 0);
    close(db).expect("closed");

    // Keys kept away from the data directory, in the configuration's
    // `[keys]`.
    let keys = root.join("keys elsewhere");
    std::fs::create_dir_all(&keys).expect("the keys' directory");
    let text = format!(
        "[auth]\nmode = \"off\"\n[keys]\nkeystore = '{}'\nunlock_file = '{}'\nallow_colocated_unlock = true\n",
        path(&keys.join("keystore")),
        path(&keys.join("unlock"))
    );
    let keyed = options(&[("security", "toml"), ("security.toml", &text)]).expect("the options");

    // What a first boot under those keys records of a directory: its keys
    // generated in their place, the directory recorded sealed in their key
    // table and marked. Its files are then cleared, marker and all — the
    // state a first boot that stopped after its record leaves, before the
    // marker and before any data.
    let sealed = root.join("sealed");
    let db = open(&[
        ("storage", "durable"),
        ("path", path(&sealed)),
        ("workers", "2"),
        ("security", "toml"),
        ("security.toml", &text),
    ])
    .expect("a database encrypted at rest under keys kept elsewhere");
    close(db).expect("closed");
    assert!(sealed.join("encrypted-at-rest").is_file(), "a first boot under keys marks the directory");
    for entry in std::fs::read_dir(&sealed).expect("the directory lists") {
        let entry = entry.expect("an entry").path();
        if entry.is_dir() {
            std::fs::remove_dir_all(&entry).expect("cleared");
        } else {
            std::fs::remove_file(&entry).expect("cleared");
        }
    }

    // ── A sealed directory, told by the configured table ────────────────
    let dataset = root.join("docs.parquet");
    let exported = report(export_with(keyed, &plain, &dataset, "Doc").expect("a plaintext directory exports"));
    assert_eq!(rows_of(&exported), &Value::Int(5));

    let refused_by_the_table = |e: Failure| {
        assert!(
            e.message.contains("encrypted-at-rest")
                && e.message.contains("keystore.table")
                && e.message.contains("records it encrypted at rest"),
            "refused, but not by the key table the options name: {e:?}"
        );
    };
    let out = root.join("out.parquet");
    refused_by_the_table(export_with(keyed, &sealed, &out, "Doc").expect_err("a sealed directory exported"));
    assert!(!out.exists(), "a refused export writes no file");
    refused_by_the_table(
        import_with(keyed, &sealed, &dataset, "Doc", true).expect_err("an import into a sealed directory ran"),
    );
    assert!(!sealed.join("engram.wal").exists(), "a refused import writes nothing");

    // ── A directory encrypted at rest, round-tripped with its keys ──────
    let secret = root.join("secret");
    let opened_keyed = |dir: &Path| {
        open(&[
            ("storage", "durable"),
            ("path", path(dir)),
            ("workers", "2"),
            ("security", "toml"),
            ("security.toml", &text),
        ])
        .expect("a database encrypted at rest under keys kept elsewhere")
    };
    let db = opened_keyed(&secret);
    let s = session(db).expect("a session");
    exec(s, "UNWIND range(1, 5) AS i CREATE (:Doc {i: i, note: 'secret-' + toString(i)})").expect("rows");
    assert_eq!(close_session(s), 0);
    close(db).expect("closed");
    assert!(secret.join("encrypted-at-rest").is_file(), "the fixture: the directory is encrypted at rest");
    let cleartext = root.join("cleartext.parquet");
    let exported = report(export_with(keyed, &secret, &cleartext, "Doc").expect("a sealed directory exports with its keys"));
    assert_eq!(rows_of(&exported), &Value::Int(5));
    let in_the_clear = std::fs::read(&cleartext).expect("the export");
    assert!(
        in_the_clear.windows(8).any(|w| w == b"secret-5"),
        "the key holder's export does not hold the notes in the clear"
    );
    // Into a new directory, encrypted at rest first, and back into the one
    // it came from.
    let copy = root.join("copy");
    let imported = report(import_with(keyed, &copy, &cleartext, "Doc", false).expect("into a new directory, sealed"));
    assert_eq!(rows_of(&imported), &Value::Int(5));
    assert!(copy.join("encrypted-at-rest").is_file(), "the new directory was not encrypted at rest");
    let log = std::fs::read(copy.join("engram.wal")).expect("its log");
    assert!(!log.windows(7).any(|w| w == b"secret-"), "the keyed import wrote a note in the clear");
    report(import_with(keyed, &secret, &cleartext, "Doc", false).expect("back into the sealed directory"));
    for (dir, sum) in [(&copy, 15), (&secret, 30)] {
        let db = opened_keyed(dir);
        let s = session(db).expect("a session");
        assert_eq!(count(s, "MATCH (d:Doc) RETURN sum(d.i)"), sum, "{}", dir.display());
        assert_eq!(count(s, "MATCH (d:Doc) WHERE d.note = 'secret-' + toString(d.i) RETURN count(d)"), sum / 3);
        assert_eq!(close_session(s), 0);
        close(db).expect("closed");
    }

    // ── A new directory said to be plaintext ────────────────────────────
    let fresh = root.join("fresh");
    std::fs::create_dir_all(&fresh).expect("a directory");
    let imported = report(import_with(keyed, &fresh, &dataset, "Doc", true).expect("an import"));
    assert_eq!(rows_of(&imported), &Value::Int(5));
    let db = open(&[("storage", "durable"), ("path", path(&fresh)), ("workers", "2")]).expect("it opens");
    let s = session(db).expect("a session");
    assert_eq!(count(s, "MATCH (d:Doc) RETURN sum(d.i)"), 15);
    assert_eq!(close_session(s), 0);
    close(db).expect("closed");

    // ── Options that would not read what they were given ────────────────
    let unread = options(&[("security.file", path(&keys.join("engram.toml")))]).expect("the options");
    let other = root.join("other");
    let refused = import_with(unread, &other, &dataset, "Doc", true).expect_err("a configuration nobody reads");
    assert_eq!(refused.code, code(ErrorCode::BadOptionValue), "{refused:?}");
    assert!(refused.message.contains("would not be read"), "{refused:?}");
    assert!(!other.exists(), "a refused import writes nothing");
    let refused = export_with(unread, &plain, &out, "Doc").expect_err("a configuration nobody reads");
    assert_eq!(refused.code, code(ErrorCode::BadOptionValue), "{refused:?}");
    assert!(!out.exists(), "a refused export writes no file");
    free_options(unread);

    // A handle that is not options is refused, and writes nothing.
    let db = open(&[("workers", "2")]).expect("a database in memory");
    let refused = import_with(db, &other, &dataset, "Doc", true).expect_err("a database is not options");
    assert_eq!(refused.code, code(ErrorCode::InvalidHandle), "{refused:?}");
    assert!(!other.exists(), "a refused import writes nothing");
    close(db).expect("closed");

    free_options(keyed);
    assert_eq!(live_handles(), 0);
    let _ = std::fs::remove_dir_all(&root);
}
