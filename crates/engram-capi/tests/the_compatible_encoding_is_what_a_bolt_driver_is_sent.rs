//! A row read in `ENGRAM_ENC_COMPAT` is byte for byte the `RECORD` a Bolt 5
//! driver is sent for the same row.
//!
//! # What this guards
//!
//! The compatible encoding exists for one reason: a program that already has
//! a Bolt decoder — every driver does — can read Engram's results in-process
//! with it, unchanged. That is true only if the bytes are the wire's, and
//! "the same values" is not the same claim: two encoders that agree on every
//! value can still differ on the width they give an integer, the order of a
//! map's keys, or whether a vector is a structure or a list. A decoder
//! written for one then meets a marker it has never seen.
//!
//! So the comparison is of BYTES, against a real listener. The database is
//! served over Bolt through the C ABI, over TLS as production serves it (the
//! test authority's `[tls]`, given as `security.toml`); a TLS session through
//! the test harness runs each statement and keeps every record as it
//! arrived, and the same statement's rows are fetched in-process in the
//! compatible encoding. The corpus is the one the full encoding is tested
//! with: every kind of value, and strings, lists and integers at every size
//! the encoding has a form for.
//!
//! The test then shows the two encodings really are two: for a path, a
//! vector and a zoned datetime the full encoding's bytes differ from the
//! wire's — which is what `ENGRAM_ENC_FULL` is for.

#![allow(unsafe_code)]

mod common;

use common::bolt::{Answer, Wire};
use common::*;
use engram_cypher::Value;

/// The rows of a chunk, each as its own bytes.
fn split(chunk: &[u8], rows: usize) -> Vec<Vec<u8>> {
    // Past the chunk's own list header, whose size depends on the count.
    let mut at = match rows {
        0..=15 => 1,
        16..=255 => 2,
        256..=65535 => 3,
        _ => 5,
    };
    let mut out = Vec::with_capacity(rows);
    for _ in 0..rows {
        // The test's own decoder, which knows both encodings' structures:
        // all that is wanted of it here is where the row ends.
        let mut decoder = eve1::Decoder::new(&chunk[at..]);
        decoder.value();
        let end = at + decoder.consumed();
        out.push(chunk[at..end].to_vec());
        at = end;
    }
    assert_eq!(at, chunk.len(), "bytes follow the chunk's last row");
    out
}

/// Every row of a result, in `encoding`, each as its own bytes.
fn rows_as_bytes(session: u64, statement: &str, encoding: u32) -> Vec<Vec<u8>> {
    let result = run(session, statement).unwrap_or_else(|e| panic!("`{statement}`: {e:?}"));
    set_encoding(result, encoding).expect("the encoding is chosen before a row is read");
    let mut all = Vec::new();
    loop {
        // Small chunks on purpose: the bytes must not depend on where a
        // chunk ends.
        let (chunk, count) = fetch(result, 64, 0).expect("a chunk");
        if count == 0 {
            break;
        }
        all.extend(split(&chunk, count));
    }
    free_result(result);
    all
}

#[test]
fn the_compatible_encoding_is_what_a_bolt_driver_is_sent() {
    let db = open_memory_over_tls();
    let s = session(db).expect("a session");
    for statement in VALUE_SETUP {
        exec(s, statement).expect("set up");
    }
    let (server, address) = serve(db, ENGRAM_SERVE_ALLOW_UNAUTHENTICATED).expect("the database is served");
    let mut wire = Wire::connect(&address);
    assert_eq!(wire.version.0, 5, "the comparison is with Bolt 5");

    let (mut records, mut bytes) = (0usize, 0usize);
    for statement in VALUE_STATEMENTS {
        let Answer::Records(sent) = wire.run(statement, Value::Map(Default::default())) else {
            panic!("`{statement}` failed over the wire");
        };
        let in_process = rows_as_bytes(s, statement, ENGRAM_ENC_COMPAT);
        assert_eq!(in_process.len(), sent.len(), "`{statement}`: the row counts differ");
        for (i, (mine, theirs)) in in_process.iter().zip(&sent).enumerate() {
            assert_eq!(
                mine, theirs,
                "`{statement}`, row {i}: the compatible encoding is not what the wire carries"
            );
            records += 1;
            bytes += mine.len();
        }
    }
    assert!(records > 700 && bytes > 50_000, "{records} records, {bytes} bytes: too little was compared");

    // And the full encoding is NOT the wire's, exactly where the wire loses
    // something: otherwise there would be one encoding with two names.
    for statement in [
        "MATCH p = (:Person {name: 'Ada'})-[:KNOWS]->(:Person) RETURN p",
        "RETURN vector([0.5, -1.5], 2, FLOAT32) AS v",
        "RETURN datetime('2020-07-01T12:00:00[Europe/Berlin]') AS zoned",
        "RETURN engram.sparse([3, 7], [1.25, 0.5]) AS sparse",
    ] {
        let full = rows_as_bytes(s, statement, ENGRAM_ENC_FULL);
        let compat = rows_as_bytes(s, statement, ENGRAM_ENC_COMPAT);
        assert_ne!(full, compat, "`{statement}`: the full encoding lost what the wire loses");
    }
    // Where the wire loses nothing, the two are the same bytes.
    for statement in [
        "MATCH (n:Engine) RETURN n",
        "MATCH (:Person)-[r:KNOWS]->(:Person) RETURN r",
        "RETURN 1, 'two', [3.0, null], {four: date('2020-01-01')}",
    ] {
        assert_eq!(
            rows_as_bytes(s, statement, ENGRAM_ENC_FULL),
            rows_as_bytes(s, statement, ENGRAM_ENC_COMPAT),
            "`{statement}`"
        );
    }

    drop(wire);
    // SAFETY: the calls take a handle, and null where the header allows it.
    unsafe {
        checked(|e| engram_server_shutdown(server, 5_000, std::ptr::null_mut(), e)).expect("the listener stops");
        assert_eq!(engram_server_free(server), 0);
    }
    assert_eq!(close_session(s), 0);
    close(db).expect("the database closes");
    assert_eq!(live_handles(), 0);
}
