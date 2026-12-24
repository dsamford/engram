//! The keystore file, as read back at boot. It lives on disk beside nothing
//! it protects, so its bytes may be anything: a corrupt or crafted file must
//! be refused — never a panic, never a root key from bytes the unlock key did
//! not seal.
#![no_main]

use engram_keystore::{UnlockKey, decode_with_key};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let _ = decode_with_key(data, &UnlockKey::new([9; 32]));
});
