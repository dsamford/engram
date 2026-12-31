//! A WRITE WHOSE SYNC FAILED IS NOT TOLD AS TAKEN BACK. Its records may be in the log,
//! and the next start then finds it: its client is told that nobody knows until then, by
//! a code no driver runs again, whether a statement's batch met the failure or a COMMIT.
//! What is certain is said too: how many batches before it stand.
//!
//! The failure is the disk's own: each case runs in this test's binary started again, in
//! a process whose files may grow only so far, where the log's growth is refused with
//! `File too large` as a full disk refuses it.
#![cfg(unix)]

use std::collections::BTreeMap;
use std::path::Path;
use std::process::Command;
use std::sync::Arc;

use engram_bolt::{BoltServer, Decoder, Pack};
use engram_cypher::Value;
use engram_graph::Graph;
use engram_key::{Namespace, Realm};
use engram_store::Store;

/// Names, to the process started again, the log it is to fail.
const FAILS_HERE: &str = "ENGRAM_TEST_LOG_THAT_CANNOT_GROW";

/// The most bytes a file of that process may hold: past what the log is made with,
/// 256 KiB of room, and short of what its first growth asks for.
const FILE_BYTES: u64 = 700 << 10;

fn msg(tag: u8, fields: Vec<Pack>) -> Vec<u8> {
    let mut payload = Vec::new();
    engram_bolt::packstream::encode_struct(tag, &fields, &mut payload).expect("encodes");
    let mut out = (payload.len() as u16).to_be_bytes().to_vec();
    out.extend_from_slice(&payload);
    out.extend_from_slice(&[0, 0]);
    out
}

fn map(entries: &[(&str, Value)]) -> Pack {
    Pack::Value(Value::Map(entries.iter().map(|(k, v)| (k.to_string(), v.clone())).collect()))
}

/// The first reply in `bytes`: its tag, and a FAILURE's code and message.
fn reply(bytes: &[u8]) -> (u8, String, String) {
    let size = u16::from_be_bytes([bytes[0], bytes[1]]) as usize;
    let Ok(Pack::Struct { tag, fields }) = Decoder::new(&bytes[2..2 + size]).decode() else {
        panic!("no message in {bytes:?}");
    };
    let said: BTreeMap<String, Value> = match fields.into_iter().next().map(Pack::into_value) {
        Some(Ok(Value::Map(m))) => m,
        other => panic!("no metadata: {other:?}"),
    };
    let of = |key: &str| match said.get(key) {
        Some(Value::Str(s)) => s.clone(),
        _ => String::new(),
    };
    (tag, of("code"), of("message"))
}

fn send(s: &mut BoltServer, tag: u8, fields: Vec<Pack>) -> (u8, String, String) {
    reply(&s.feed(&msg(tag, fields)).expect("fed"))
}

fn run(s: &mut BoltServer, q: &str) -> (u8, String, String) {
    send(s, 0x10, vec![Pack::Value(Value::Str(q.into())), map(&[]), map(&[])])
}

/// A text of 210,000 characters, over three quarters of the log's room: the sync of what
/// holds it writes more.
fn long_text() -> String {
    format!("replace(replace('{}', 'x', '{}'), 'y', '{}')", "x".repeat(21), "y".repeat(100), "z".repeat(100))
}

/// `case` of a session over the log at `path`: what its client is told.
fn told_here(case: &str, path: &str) -> (u8, String, String) {
    let graph = Arc::new(Graph::new(Store::open_wal(Path::new(path)).expect("a log"), Realm(1), Namespace(1)));
    let mut s = BoltServer::shared(graph);
    s.feed(&[0x60, 0x60, 0xB0, 0x17, 0, 0, 4, 5, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]).expect("handshake");
    assert_eq!(send(&mut s, 0x01, vec![map(&[])]).0, 0x70, "HELLO");
    assert_eq!(send(&mut s, 0x6A, vec![map(&[("scheme", Value::Str("none".into()))])]).0, 0x70, "LOGON");
    if case == "batch" {
        let q = format!(
            "UNWIND range(1, 3) AS i CALL {{ WITH i CREATE (:Crate {{n: i, t: CASE i WHEN 2 THEN {} END}}) }} \
             IN TRANSACTIONS OF 1 ROW",
            long_text()
        );
        return run(&mut s, &q);
    }
    assert_eq!(send(&mut s, 0x11, vec![map(&[])]).0, 0x70, "BEGIN");
    assert_eq!(run(&mut s, &format!("CREATE (:Crate {{n: 1, t: {}}})", long_text())).0, 0x70, "RUN");
    assert_eq!(send(&mut s, 0x3F, vec![map(&[("n", Value::Int(-1))])]).0, 0x70, "PULL");
    send(&mut s, 0x12, Vec::new())
}

/// How many crates a start on the log at `path` finds.
fn found(path: &Path) -> i64 {
    let graph = Graph::new(Store::open_wal(path).expect("the log opens again"), Realm(1), Namespace(1));
    let read = engram_cypher::parse_statement("MATCH (n:Crate) RETURN count(n)").expect("parses");
    let rows = engram_graph::run_query(&graph, &read, BTreeMap::new()).expect("read").rows;
    let Value::Int(n) = rows[0][0] else { panic!("a count: {rows:?}") };
    n
}

#[test]
fn its_client_is_told_that_nobody_knows() {
    if let Ok(at) = std::env::var(FAILS_HERE) {
        let (case, path) = at.split_once(':').expect("a case and a path");
        println!("[told] {:?}", told_here(case, path));
        return;
    }
    for (case, code, stands) in [
        // The first batch stands, and the second is found: nobody was told so.
        ("batch", "Neo.ClientError.Statement.ExecutionFailed", 2),
        ("commit", "Neo.DatabaseError.Transaction.TransactionCommitFailed", 1),
    ] {
        let log = std::env::temp_dir().join(format!("engram-sync-failed-{case}-{}.log", std::process::id()));
        let _ = std::fs::remove_file(&log);
        let ran = Command::new("/bin/sh")
            // A write past the bound is an error, where the signal it raises is ignored.
            // `ulimit -f` counts blocks of 512 bytes.
            .args(["-c", &format!("trap '' XFSZ; ulimit -f {}; exec \"$0\" \"$@\"", FILE_BYTES / 512)])
            .arg(std::env::current_exe().expect("this test's binary"))
            .args(["--exact", "its_client_is_told_that_nobody_knows", "--nocapture"])
            .env(FAILS_HERE, format!("{case}:{}", log.display()))
            .output()
            .expect("the test's own binary starts");
        let said = String::from_utf8_lossy(&ran.stdout);
        let all = format!("{said}\n{}", String::from_utf8_lossy(&ran.stderr));
        let told = said.split("[told] ").nth(1).and_then(|t| t.lines().next()).unwrap_or_default();
        assert!(told.contains(code) && told.contains("File too large"), "the premise, {case}: its sync failed: {all}");
        assert_eq!(found(&log), stands, "the premise, {case}: a start finds what was not acknowledged");
        let _ = std::fs::remove_file(&log);
        for promise in ["unwound", "nothing was published", "nothing of it"] {
            assert!(!told.contains(promise), "a {case} a start finds is told as taken back: {told}");
        }
        assert!(
            told.contains("whether it stands is known only when it is opened again"),
            "a {case} is not told as one nobody knows of: {told}"
        );
        if case == "batch" {
            let first = "What 1 batch of its CALL { ... } IN TRANSACTIONS, of 1 row, had committed by then stands";
            assert!(told.contains(first), "it does not say what is certain: {told}");
        }
    }
}
