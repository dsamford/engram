//! PackStream, the value encoding every Bolt message is written in: decode a
//! structure, then map it to a Cypher value. Bounded nesting (`MAX_DEPTH`) is
//! the property an unbounded recursion once broke; a panic or a stack overflow
//! here is a remote crash.
#![no_main]

use engram_bolt::{Decoder, decode_value};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let mut d = Decoder::new(data);
    while let Ok(p) = d.decode() {
        let _ = decode_value(p);
        if d.done() {
            break;
        }
    }
});
