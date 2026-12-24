#![allow(clippy::disallowed_methods)]
//! A database whose key table holds a realm under a customer-held key the
//! configuration no longer declares says so in its open report, as the
//! server's boot says it and records it (remediation plan M33, the R4
//! review's F184).
//!
//! # What this guards
//!
//! A tenant's realm bound to its own key — `BIND REALM 7 KEYS TO 'acme'` —
//! has its keys wrapped by that key alone. Take `[[keys.tenant]]` `acme` out
//! of the configuration, and nothing unwraps them: the realm is not served,
//! no new key is made for it, and every other realm is. That is a weakened
//! default, and a program that embeds the database reads its weakened
//! defaults from the open report, not from the server's log. The report is
//! the boot's one list, so the realm is named there, with the key, in the
//! words the boot logs.
//!
//! The customer's key is a custodian of the test's own, named as OpenBao's
//! custodian for a tenant names itself (`bao:<tenant>`): the library's tests
//! have no OpenBao, and what is tested is which custodian the open names,
//! not how it wraps.

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use engram::{Database, Options, Security};
use engram_crypto::{Custodian, KeyError, KeyId, KeyMaterial, WrappedKey};
use engram_key::Realm;

struct TmpDir(PathBuf);

impl TmpDir {
    fn new(tag: &str) -> TmpDir {
        static N: AtomicU64 = AtomicU64::new(0);
        let dir = std::env::temp_dir().join(format!(
            "engram-lib-undeclared-{tag}-{}-{}",
            std::process::id(),
            N.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join("keys")).expect("create the test directory");
        TmpDir(dir)
    }
}

impl Drop for TmpDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn lit(p: &Path) -> String {
    format!("'{}'", p.display()).replace('\\', "/")
}

/// The tenant `acme`'s key, while the configuration declares it. Its
/// wrapping hides nothing: test code only, and nothing is unwrapped through
/// it once the configuration no longer names it.
struct Acme;

impl Custodian for Acme {
    fn name(&self) -> &str {
        "bao:acme"
    }
    fn root_epoch(&self) -> u32 {
        1
    }
    fn wrap(&self, _id: KeyId, material: &KeyMaterial) -> Result<WrappedKey, KeyError> {
        Ok(WrappedKey {
            custodian: self.name().to_string(),
            root_epoch: 1,
            bytes: material.expose().to_vec(),
        })
    }
    fn unwrap(&self, _id: KeyId, wrapped: &WrappedKey) -> Result<KeyMaterial, KeyError> {
        let bytes: [u8; 32] = wrapped.bytes.as_slice().try_into().map_err(|_| KeyError::Refused)?;
        Ok(KeyMaterial::new(bytes))
    }
}

#[test]
fn an_open_report_names_a_realm_whose_customer_key_is_no_longer_declared() {
    let d = TmpDir::new("open");
    let text = format!(
        "[keys]\nkeystore = {}\nunlock_file = {}\n\n[audit]\nallow_unaudited = true\n\n\
         [[namespace]]\nrealm = 7\nnamespace = 1\n",
        lit(&d.0.join("keys/keystore")),
        lit(&d.0.join("keys/unlock")),
    );
    // Realm 7 under its tenant's key, as BIND REALM 7 KEYS TO 'acme' puts it,
    // in the key table the database opens next.
    {
        let sec = engram_server::config::SecurityConfig::parse(&text).expect("the configuration parses");
        let ring = engram_server::audit::open_ring(sec.keys.as_ref().expect("[keys]"), None).expect("the key ring");
        ring.bind_realm(Realm(7), Arc::new(Acme));
        ring.provision(Realm(7), 1).expect("realm 7's key, wrapped by its tenant's");
        ring.release_table();
    }
    // The configuration declares no `acme`: the database opens, and its
    // report names the realm and the key, as the boot logs them.
    let db = Database::open(Options::in_memory().security(Security::Toml(text))).expect("the database opens");
    let weakened = db.open_report().weakened.clone();
    db.close().expect("it closes");
    let line = weakened
        .iter()
        .find(|w| w.contains("realm 7") && w.contains("no longer declares"))
        .unwrap_or_else(|| panic!("the open report does not name realm 7 and its undeclared key: {weakened:#?}"));
    assert!(
        line.contains("\"acme\"") && line.contains("[[keys.tenant]]"),
        "the line names the key and what to declare again: {line}"
    );
}
