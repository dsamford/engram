//! The root beacon's decoder, driven by one input, and what it must keep
//! whatever the input is (remediation plan V3): a beacon is refused as
//! corrupt or decoded — never a panic — what decodes encodes back to the
//! same bytes, and it decodes under the sequence its name carries and no
//! other, so a stale payload copied under a newer name is refused, never
//! read as the newer root (the rewind discovery exists to refuse).
//!
//! Test code only, shared so that the fuzzer and the regression suite check
//! one rule: the `beacon_decode` fuzz target includes this file by path and
//! calls [`beacon_decode`], and `fuzz_seeds.rs` replays the committed seeds
//! through it. It answers `Err` naming the rule an input broke; a panic in
//! the decoder is a broken rule too.

#![allow(dead_code)]

use engram_objstore::{RootBeacon, TierError};

/// What the target made of its input, for the seed suite to hold each seed
/// to.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct Outcome {
    /// It decoded, as the beacon its name says it is.
    pub decoded: bool,
}

/// The input is the sequence a beacon's name carries, big-endian, then the
/// beacon's payload as the bucket holds it.
pub fn beacon_decode(data: &[u8]) -> Result<Outcome, String> {
    if data.len() < 8 {
        return Ok(Outcome::default());
    }
    let (name, payload) = data.split_at(8);
    let named = u64::from_be_bytes(name.try_into().expect("8 bytes"));
    let beacon = match RootBeacon::decode(payload, named) {
        Ok(beacon) => beacon,
        Err(TierError::Corrupt { .. }) => return Ok(Outcome::default()),
        Err(other) => return Err(format!("a beacon was refused as {other}, not as corrupt")),
    };
    if beacon.seq != named {
        return Err(format!("a beacon named {named} decoded as advance {}", beacon.seq));
    }
    if beacon.encode() != payload {
        return Err(format!("a beacon that decodes encodes to other bytes: {beacon:?}"));
    }
    for other in [named.wrapping_add(1), named.wrapping_sub(1), !named] {
        if RootBeacon::decode(payload, other).is_ok() {
            return Err(format!("the payload of beacon {named} decoded under the name of beacon {other}"));
        }
    }
    Ok(Outcome { decoded: true })
}
