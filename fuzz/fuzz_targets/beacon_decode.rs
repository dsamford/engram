//! The object tier's root beacon, as a fresh site's discovery reads the
//! newest one back (`RootBeacon::decode`) before it has restored anything to
//! judge it with. The bucket's bytes are only as trustworthy as the bucket:
//! a beacon is refused or decoded — never a panic — what decodes encodes
//! back to the same bytes, and it decodes only under the sequence its own
//! name carries, so a stale payload copied under a newer name never reads
//! as the newer root.
//!
//! The input is the sequence the beacon's name carries, big-endian, then the
//! payload. The rules are `crates/engram-objstore/tests/support/beacon.rs`,
//! which this includes. Seeds: `corpus/beacon_decode/*.seed`, beacons an
//! advance of the root wrote, written by `write_the_beacon_fuzz_seeds` in
//! `crates/engram-objstore/tests/fuzz_seeds.rs`.
#![no_main]

use libfuzzer_sys::fuzz_target;

#[path = "../../crates/engram-objstore/tests/support/beacon.rs"]
mod beacon;

fuzz_target!(|data: &[u8]| {
    if let Err(why) = beacon::beacon_decode(data) {
        panic!("{why}");
    }
});
