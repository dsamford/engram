#![allow(clippy::disallowed_methods)]
//! `--verify-keystore-backup -` proves a copy of the keys that comes as a tar
//! archive on standard input: the proof, the record and the exit status are those
//! of a copy in a folder, and nothing of the copy is left on a disk.

use std::collections::BTreeMap;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};

use engram_key::{KeyPrefix, Kind, Namespace, Partition, Realm};
use engram_server::at_rest::{backup_stamp, prepare};
use engram_server::config::SecurityConfig;
use engram_store::{Store, StoredValue};

/// A server's folder with a key for realm 1, and its configuration.
fn server(tag: &str) -> (PathBuf, SecurityConfig, PathBuf) {
    let r = std::env::temp_dir().join(format!("engram-copy-stdin-{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&r);
    for d in ["conf", "data", "tmp"] {
        std::fs::create_dir_all(r.join(d)).expect("dir");
    }
    let path = r.join("conf/engram.toml");
    let text = format!(
        "[auth]\nmode = \"off\"\n\n[keys]\nkeystore = '{}'\nunlock_file = '{}'\nallow_colocated_unlock = true\n",
        r.join("conf/keystore").display(),
        r.join("conf/unlock").display()
    );
    std::fs::write(&path, text).expect("write config");
    let sec = SecurityConfig::load(&path).expect("loads");
    let at_rest = prepare(&sec, &r.join("data")).expect("prepare").at_rest.expect("on for a fresh directory");
    let px = KeyPrefix { realm: Realm(1), namespace: Namespace(1), kind: Kind::NODE, partition: Partition(1) };
    Store::with_at_rest(at_rest).put(&px, b"k", StoredValue::Plain(b"v".to_vec())).expect("put");
    (r, sec, path)
}

fn entry(name: &str, bytes: &[u8]) -> Vec<u8> {
    let mut h = [0u8; 512];
    h[..name.len()].copy_from_slice(name.as_bytes());
    h[124..135].copy_from_slice(format!("{:011o}", bytes.len()).as_bytes());
    h[148..156].copy_from_slice(b"        ");
    h[156] = b'0';
    h[257..265].copy_from_slice(b"ustar\x0000");
    let sum: u32 = h.iter().map(|b| u32::from(*b)).sum();
    h[148..155].copy_from_slice(format!("{sum:06o}\0").as_bytes());
    let mut out = h.to_vec();
    out.extend_from_slice(bytes);
    out.resize(out.len().next_multiple_of(512), 0);
    out
}

/// The live keys' three files as an operator archives them.
fn archive(r: &Path) -> Vec<u8> {
    let mut out = Vec::new();
    for f in ["keystore", "keystore.table", "unlock"] {
        out.extend(entry(&format!("data.keys/{f}"), &std::fs::read(r.join("conf").join(f)).expect("read")));
    }
    out.resize(out.len() + 1024, 0);
    out
}

fn verify(r: &Path, config: &Path, piped: &[u8]) -> Output {
    let mut bin = std::env::current_exe().expect("current exe");
    bin.pop();
    if bin.ends_with("deps") {
        bin.pop();
    }
    let mut child = Command::new(bin.join(format!("engram-server{}", std::env::consts::EXE_SUFFIX)))
        .args(["--config", config.to_str().expect("a path"), "--verify-keystore-backup", "-"])
        .current_dir(r.join("tmp"))
        .envs(["TMPDIR", "TMP", "TEMP"].map(|v| (v, r.join("tmp"))))
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("run");
    // One that refuses early reads no further.
    let _ = child.stdin.take().expect("piped").write_all(piped);
    child.wait_with_output().expect("ends")
}

/// Every file under `at`, with what it holds.
fn files(at: &Path, into: &mut BTreeMap<PathBuf, Vec<u8>>) {
    for e in std::fs::read_dir(at).expect("a folder").flatten() {
        if e.path().is_dir() {
            files(&e.path(), into);
        } else {
            into.insert(e.path(), std::fs::read(e.path()).expect("read"));
        }
    }
}

fn all(r: &Path) -> BTreeMap<PathBuf, Vec<u8>> {
    let mut found = BTreeMap::new();
    files(r, &mut found);
    found
}

#[test]
fn a_copy_on_standard_input_is_proven_and_nothing_of_it_is_left() {
    let (r, sec, config) = server("right");
    let stamp = backup_stamp(&sec.keys.as_ref().expect("keys").keystore);
    let before = all(&r);
    let out = verify(&r, &config, &archive(&r));
    let (said, told) = (String::from_utf8_lossy(&out.stdout), String::from_utf8_lossy(&out.stderr));
    assert!(out.status.success(), "a whole copy didn't verify: {told}");
    assert!(said.starts_with("verified: ") && said.contains("standard input"), "{said}");
    assert!(told.contains("1 other file(s) of the archive were passed over"), "the unlock file goes unsaid: {told}");
    let mut after = all(&r);
    assert!(after.remove(&stamp).is_some(), "the verification wasn't recorded");
    assert!(before == after, "the verification left or changed a file: {:?}", after.keys());
    let _ = std::fs::remove_dir_all(&r);
}

#[test]
fn a_copy_that_lacks_a_key_or_is_not_whole_is_refused_and_not_recorded() {
    let (r, sec, config) = server("wrong");
    let stamp = backup_stamp(&sec.keys.as_ref().expect("keys").keystore);
    let older = archive(&r);
    prepare(&sec, &r.join("data")).expect("prepare").at_rest.expect("on").rotate(Realm(1)).expect("rotate");
    let now = archive(&r);
    let mut gzip = vec![0x1f, 0x8b, 8, 0];
    gzip.resize(900, 9);
    let table_alone = entry("keystore.table", &std::fs::read(r.join("conf/keystore.table")).expect("read"));
    let table_alone = [table_alone, vec![0; 1024]].concat();
    let before = all(&r);
    for (piped, says) in [
        (&older[..], "realm 1 epoch 2"),
        (&now[..now.len() - 700], "ends before its end"),
        (&gzip[..], "gzip"),
        (&table_alone[..], "holds no `keystore`"),
        (&b""[..], "nothing came"),
    ] {
        let out = verify(&r, &config, piped);
        let told = String::from_utf8_lossy(&out.stderr);
        assert_eq!(out.status.code(), Some(1), "{says}: {told}");
        assert!(told.contains("did NOT verify") && told.contains(says), "{says}: {told}");
        assert!(!stamp.exists(), "a copy that didn't verify was recorded: {says}");
    }
    assert!(before == all(&r), "a refused copy left or changed a file");
    assert!(verify(&r, &config, &now).status.success(), "THE CONTROL: a copy made now verifies");
    let _ = std::fs::remove_dir_all(&r);
}
