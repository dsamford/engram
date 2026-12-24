//! The audit thread counts the batches it appended and synced
//! (`audit::counters::BATCHES`, exported as `engram_audit_batches_total`):
//! each is one fsync of the chain, so the records made durable over the
//! batches is what an fsync is shared by (security plan P6). A batch whose
//! sync failed made nothing durable and cost no fsync, since the log's flush
//! refused it before the fsync was reached. Counted, it would show a failing
//! trail syncing batches it never synced, and a records-per-fsync figure
//! taken from the metric would be wrong in the one case an operator looks at.
//!
//! The chain's writes are made to fail as the latched-log test makes them
//! fail through the binary: the test takes a lock on the chain's file, and
//! Windows refuses every write another handle makes to a locked range. The
//! database runs in this process under the host's poisoning policy, so the
//! trail's refusal poisons it rather than ending the process, and the
//! counters can be read after it. Other systems do not enforce such a lock
//! against a write, and there the file holds no test: the audit module's
//! unit test of the same name holds the count on every platform, failing
//! the sync through the trail's fault seam and reading that trail's own
//! count of its batches.
//!
//! The database is served over the harness's TLS, as a deployment's is.
//!
//! One test in this file: it reads process-wide counters.
#![allow(clippy::disallowed_methods)]
#![cfg(windows)]

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::{Duration, Instant};

use engram_bolt::{Decoder, Pack};
use engram_cypher::Value;
use engram_key::{Namespace, Realm};
use engram_log::FSYNCS;
use engram_server::ServerConfig;
use engram_server::audit::counters::{BATCHES, RECORDS};
use engram_server::config::SecurityConfig;
use engram_server::host::{Host, HostOptions};
use engram_store::Store;
use engram_test_tls::{Stream, pki};

const DRIVER_HANDSHAKE: [u8; 20] = [
    0x60, 0x60, 0xB0, 0x17, 0x00, 0x00, 0x04, 0x05, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00,
];

fn msg(tag: u8, fields: Vec<Pack>) -> Vec<u8> {
    let mut payload = Vec::new();
    engram_bolt::packstream::encode_struct(tag, &fields, &mut payload).expect("encode");
    let mut out = (payload.len() as u16).to_be_bytes().to_vec();
    out.extend_from_slice(&payload);
    out.extend_from_slice(&[0, 0]);
    out
}

fn map(pairs: &[(&str, Value)]) -> Pack {
    Pack::Value(Value::Map(
        pairs.iter().map(|(k, v)| (k.to_string(), v.clone())).collect(),
    ))
}

fn read_tag(sock: &mut Stream) -> u8 {
    let mut payload = Vec::new();
    loop {
        let mut h = [0u8; 2];
        sock.read_exact(&mut h).expect("chunk header");
        let size = u16::from_be_bytes(h) as usize;
        if size == 0 {
            if payload.is_empty() {
                continue;
            }
            let Ok(Pack::Struct { tag, .. }) = Decoder::new(&payload).decode() else {
                panic!("an undecodable message");
            };
            return tag;
        }
        let mut chunk = vec![0u8; size];
        sock.read_exact(&mut chunk).expect("chunk");
        payload.extend_from_slice(&chunk);
    }
}

fn lit(p: &Path) -> String {
    format!("'{}'", p.display())
}

/// A session logged on as `principal`.
fn session(addr: SocketAddr, principal: &str) -> Stream {
    let mut s = engram_test_tls::stream(addr).expect("connect");
    s.set_read_timeout(Some(Duration::from_secs(30))).expect("timeout");
    s.write_all(&DRIVER_HANDSHAKE).expect("handshake");
    let mut v = [0u8; 4];
    s.read_exact(&mut v).expect("version");
    s.write_all(&msg(0x01, vec![map(&[])])).expect("hello");
    assert_eq!(read_tag(&mut s), 0x70, "HELLO");
    s.write_all(&msg(
        0x6A,
        vec![map(&[
            ("scheme", Value::Str("basic".into())),
            ("principal", Value::Str(principal.into())),
            ("credentials", Value::Str("pw".into())),
        ])],
    ))
    .expect("logon");
    assert_eq!(read_tag(&mut s), 0x70, "{principal}'s LOGON");
    s
}

/// The chain's fsyncs, the audit thread's batches and the records made
/// durable.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Counts {
    fsyncs: u64,
    batches: u64,
    records: u64,
}

impl Counts {
    fn now() -> Counts {
        Counts {
            fsyncs: FSYNCS.load(Ordering::Acquire),
            batches: BATCHES.load(Ordering::Acquire),
            records: RECORDS.load(Ordering::Acquire),
        }
    }

    /// The counts once nothing moves them.
    fn settled() -> Counts {
        let mut last = Counts::now();
        loop {
            std::thread::sleep(Duration::from_millis(300));
            let now = Counts::now();
            if now == last {
                return now;
            }
            last = now;
        }
    }
}

#[test]
fn an_audit_batch_whose_sync_failed_is_not_counted_as_synced() {
    let root: PathBuf = std::env::temp_dir().join(format!("engram-srv-unsynced-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    for d in ["conf", "audit", "beacons", "export"] {
        std::fs::create_dir_all(root.join(d)).expect("dir");
    }
    let phc = engram_authz::hash_password("pw", &engram_crypto::SystemKeyRng::new(), (64, 1, 1)).expect("hash");
    std::fs::write(root.join("conf/reader.phc"), phc).expect("write");
    let verifier = format!("file:{}", root.join("conf/reader.phc").display()).replace('\\', "/");
    let sec = SecurityConfig::parse(&format!(
        "[keys]\nkeystore = {}\nunlock_file = {}\n\n\
         [audit]\ndir = {}\nbeacons = {}\n\
         [[audit.export]]\nkind = \"jsonl\"\npath = {}\n\n\
         [[auth.local]]\nsubject = \"reader\"\nverifier = \"{verifier}\"\nrealms = [1]\nroles = [\"reader\"]\n\
         [[auth.role]]\nname = \"reader\"\n\
         [[auth.grant]]\nrole = \"reader\"\naction = \"read\"\nresource = \"realm:1\"\n\n{}",
        lit(&root.join("conf/keystore")),
        lit(&root.join("conf/unlock")),
        lit(&root.join("audit")),
        lit(&root.join("beacons/beacons")),
        lit(&root.join("export/audit.jsonl")),
        pki().tls_section(),
    ))
    .expect("parses");
    let cfg = ServerConfig {
        security: Some(Arc::new(sec)),
        read_timeout: Some(Duration::from_secs(30)),
        ..ServerConfig::default()
    };
    // The host's default policy poisons the database when its trail's log
    // refuses a write, where the binary's would end the process.
    let host = Host::start(|| (Store::new(), Realm(1), Namespace(1)), cfg, HostOptions::default()).expect("boot");
    let server = host.serve(TcpListener::bind("127.0.0.1:0").expect("bind")).expect("serve");
    assert!(server.tls(), "the database is served over TLS");
    let mut s = session(server.local_addr(), "reader");
    let before = Counts::settled();

    // Every write the trail makes to its chain is refused from here on.
    let held = std::fs::OpenOptions::new()
        .read(true)
        .open(root.join("audit/audit.wal"))
        .expect("open the chain to lock it");
    held.lock().expect("lock the chain");

    // A denied write, whose record must be durable before its FAILURE: the
    // trail appends it, and its sync meets the lock.
    let mut b = msg(0x10, vec![Pack::Value(Value::Str("CREATE (:Secret)".into())), map(&[]), map(&[])]);
    b.extend(msg(0x3F, vec![map(&[("n", Value::Int(-1))])]));
    s.write_all(&b).expect("run");
    let deadline = Instant::now() + Duration::from_secs(30);
    while host.poisoned().is_none() {
        assert!(
            Instant::now() < deadline,
            "the trail's log never refused a write through the lock on its file"
        );
        std::thread::sleep(Duration::from_millis(20));
    }
    let after = Counts::settled();

    assert_eq!(
        after.records, before.records,
        "a record was made durable through a chain whose file refused its writes"
    );
    assert_eq!(
        after.fsyncs, before.fsyncs,
        "the chain was fsynced {} time(s) through a file that refused its writes",
        after.fsyncs - before.fsyncs
    );
    assert_eq!(
        after.batches,
        before.batches,
        "{} batch(es) were counted as appended and synced, and none reached the disk: a batch whose sync \
         failed was counted as synced",
        after.batches - before.batches
    );

    drop(s);
    drop(held);
    let _ = server.shutdown(Duration::from_secs(10));
    let _ = host.shutdown(Duration::from_secs(10));
    let _ = std::fs::remove_dir_all(&root);
}
