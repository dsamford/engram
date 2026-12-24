//! The key encoding's decoders, all driven by one input, and what each must
//! keep whatever the input is (remediation plan V3): a variable-length
//! component ([`decode_var_bytes`]), the fixed prefix
//! ([`KeyPrefix::decode`]), the inverted commit timestamp
//! ([`decode_commit_ts`]) and a whole key split into the three
//! ([`split_key`]). Each refuses or decodes — never a panic — none says it
//! consumed more than it was given, and what decodes encodes back to the
//! bytes it was read from: a key read on a guess is a row filed under the
//! wrong tenant, namespace or version.
//!
//! Test code only, shared so that the fuzzer and the regression suite check
//! one rule: the `key_codecs` fuzz target includes this file by path and
//! calls [`key_codecs`], and `fuzz_seeds.rs` replays the committed seeds and
//! their near misses through it. It answers `Err` naming the rule an input
//! broke; a panic in a decoder is a broken rule too.

#![allow(dead_code)]

use engram_key::{
    COMMIT_TS_LEN, KeyPrefix, PREFIX_LEN, decode_commit_ts, decode_var_bytes, encode_commit_ts, encode_key,
    encode_var_bytes, split_key,
};

/// Which decoders reached their answer, for the seed suite to hold each seed
/// to.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct Outcome {
    /// A variable-length component decoded from the front of the input.
    pub var_bytes: bool,
    /// A prefix decoded from the front of the input.
    pub prefix: bool,
    /// A commit timestamp decoded from the front of the input.
    pub commit_ts: bool,
    /// The whole input split as a key.
    pub key: bool,
}

/// Every decoder, over the whole input.
pub fn key_codecs(data: &[u8]) -> Result<Outcome, String> {
    let mut got = Outcome::default();
    if let Some((payload, used)) = decode_var_bytes(data) {
        if used > data.len() {
            return Err(format!("a variable component consumed {used} of {} bytes", data.len()));
        }
        let mut again = Vec::new();
        encode_var_bytes(&payload, &mut again);
        if again != data[..used] {
            return Err(format!("a variable component of {used} bytes decoded to one that encodes to {}", again.len()));
        }
        got.var_bytes = true;
    }
    if let Some((prefix, used)) = KeyPrefix::decode(data) {
        if used != PREFIX_LEN || used > data.len() {
            return Err(format!("a prefix consumed {used} of {} bytes", data.len()));
        }
        let mut again = Vec::new();
        prefix.encode_into(&mut again);
        if again != data[..used] {
            return Err(format!("a prefix decoded as {prefix:?}, which encodes to other bytes"));
        }
        got.prefix = true;
    }
    if let Some(ts) = decode_commit_ts(data) {
        let mut again = Vec::new();
        encode_commit_ts(ts, &mut again);
        if data.len() < COMMIT_TS_LEN || again != data[..COMMIT_TS_LEN] {
            return Err(format!("a commit timestamp decoded as {ts}, which encodes to other bytes"));
        }
        got.commit_ts = true;
    }
    if let Some((prefix, body, ts)) = split_key(data) {
        if data.len() < PREFIX_LEN + COMMIT_TS_LEN || body != &data[PREFIX_LEN..data.len() - COMMIT_TS_LEN] {
            return Err(format!("a key of {} bytes split with a body of {}", data.len(), body.len()));
        }
        if encode_key(&prefix, body, ts) != data {
            return Err(format!("a key split as {prefix:?} at {ts}, which encodes to other bytes"));
        }
        got.key = true;
    }
    Ok(got)
}
