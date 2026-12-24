//! The first bytes any peer sends: the Bolt preamble, the version proposals,
//! the manifest exchange. Reachable by anything that can open the port, before
//! any credential. The session may refuse — it must never panic, and it must
//! not grow without bound.
#![no_main]

use engram_bolt::BoltServer;
use engram_graph::Graph;
use engram_key::{Namespace, Realm};
use engram_store::Store;
use libfuzzer_sys::fuzz_target;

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
    // Fed in the pieces the input's first byte chooses, because a TCP read
    // delivers arbitrary splits and the assembler must be split-invariant.
    let (split, rest) = match data.split_first() {
        Some((b, rest)) => ((*b as usize % 17) + 1, rest),
        None => return,
    };
    for chunk in rest.chunks(split) {
        if s.feed(chunk).is_err() {
            return;
        }
    }
}
