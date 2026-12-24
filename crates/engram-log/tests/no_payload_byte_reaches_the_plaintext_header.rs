//! No payload byte reaches an entry's plaintext routing header. The header is
//! what every replication site reads without a key, and a payload is what a
//! destroyed key shreds, so a payload byte in the header would be tenant data
//! that outlives its key in every copy of the log. Entries under one header
//! with payloads that differ are appended to a log with a durable sink, and
//! the header each one is held under, in memory, read back from the file and
//! as the file's own bytes, is exactly the encoding of the fields it was given.

use engram_key::{Kind, Namespace, Partition, Realm};
use engram_log::{CommitLog, HEADER_LEN, Op, RoutingHeader, WAL_HEADER_LEN, Wal};

#[test]
fn no_payload_byte_reaches_the_plaintext_header() {
    let dir = std::env::temp_dir().join(format!("engram-header-holds-no-payload-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("dir");
    let path = dir.join("log.wal");
    let header = RoutingHeader {
        realm: Realm(7),
        namespace: Namespace(3),
        kind: Kind::NODE,
        partition: Partition(0x0102_0304),
        op: Op::Put,
        commit_ts: 42,
        continues: false,
    };
    // Payloads that differ in every byte a field could be taken from: the
    // first, the last and the length, and one with no byte at all.
    let payloads: Vec<Vec<u8>> = vec![
        Vec::new(),
        vec![0x00],
        vec![0xff; 3],
        b"a salary of 120000".to_vec(),
        (0..=255u8).collect(),
        vec![0x5a; 4096],
    ];
    {
        let (_, sink) = Wal::open(&path).expect("open");
        let mut log = CommitLog::new();
        log.attach_sink(sink);
        for p in &payloads {
            log.append(header, p.clone());
        }
        log.sync().expect("sync");
        for (e, p) in log.entries().iter().zip(&payloads) {
            assert_eq!(
                e.header, header,
                "the entry at {} holds a header other than the one it was appended under, after a payload of {} \
                 byte(s)",
                e.seq,
                p.len()
            );
            assert_eq!(&e.payload, p, "the entry at {} holds another payload", e.seq);
        }
    }

    let (_, read) = Wal::read(&path).expect("read back");
    assert_eq!(read.len(), payloads.len(), "every record is read back");
    for e in &read {
        assert_eq!(e.header, header, "the record at {} reads back under another header", e.seq);
    }

    // The file's own bytes: after the file's header, each record is
    // `seq ‖ routing header ‖ payload length ‖ payload ‖ hash`.
    let bytes = std::fs::read(&path).expect("the file");
    let mut at = WAL_HEADER_LEN;
    for (seq, p) in payloads.iter().enumerate() {
        assert_eq!(bytes[at..at + 8], (seq as u64).to_be_bytes(), "the record at {seq} starts where it should");
        at += 8;
        assert_eq!(
            bytes[at..at + HEADER_LEN],
            header.encode(),
            "the record at {seq}'s plaintext header is not the encoding of the fields it was given"
        );
        at += HEADER_LEN;
        assert_eq!(bytes[at..at + 4], (p.len() as u32).to_be_bytes());
        at += 4;
        assert_eq!(&bytes[at..at + p.len()], &p[..]);
        at += p.len() + 32;
    }
    let _ = std::fs::remove_dir_all(&dir);
}
