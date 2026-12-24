//! Everything after the handshake that an unauthenticated peer can send:
//! chunked messages, HELLO and LOGON maps, and — because credentials are not
//! yet a precondition — every request message the session state machine
//! accepts. The session is negotiated to 6.0 first so the fuzzer spends its
//! time past the preamble. It may refuse; it must never panic.
#![no_main]

use engram_bolt::BoltServer;
use engram_graph::Graph;
use engram_key::{Namespace, Realm};
use engram_store::Store;
use libfuzzer_sys::fuzz_target;

/// The 6.x driver's handshake (manifest v1, 5.8..5.0 as a range), then the
/// pick of 6.0 with no capabilities.
const HANDSHAKE: [u8; 20] = [
    0x60, 0x60, 0xB0, 0x17, 0x00, 0x00, 0x01, 0xFF, 0x00, 0x08, 0x08, 0x05, 0x00, 0x02, 0x04,
    0x04, 0x00, 0x00, 0x00, 0x03,
];
const PICK_6_0: [u8; 5] = [0x00, 0x00, 0x00, 0x06, 0x00];

fuzz_target!(|data: &[u8]| {
    let data = data.to_vec();
    // On a stack the size the server gives its workers: a RUN reaches the
    // Cypher parser, whose nesting bound is reachable only there.
    std::thread::Builder::new()
        .stack_size(engram_cypher::MIN_PARSER_STACK_BYTES)
        .spawn(move || session(&data))
        .expect("spawn")
        .join()
        .expect("the session panicked");
});

fn session(data: &[u8]) {
    let mut s = BoltServer::new(Graph::new(Store::new(), Realm(1), Namespace(1)));
    if s.feed(&HANDSHAKE).is_err() || s.feed(&PICK_6_0).is_err() {
        return;
    }
    let (split, rest) = match data.split_first() {
        Some((b, rest)) => ((*b as usize % 64) + 1, rest),
        None => return,
    };
    for chunk in rest.chunks(split) {
        if s.feed(chunk).is_err() {
            return;
        }
    }
}
