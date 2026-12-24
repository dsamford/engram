//! A live OpenBao, for the tests that run against one: where it is, read from
//! the variables every live test reads, and a guard that deletes the Transit
//! keys a test made there, however the test ends.
//!
//! `ENGRAM_TEST_BAO_ADDR` names the server; without it a live test says SKIP,
//! loudly, since a live test that passes silently by not running is the
//! failure this project is organised against. `ENGRAM_TEST_BAO_TOKEN` holds a
//! token allowed to create, read, use and delete `<mount>/keys/engram-live-*`
//! (and, for its sweep, to list `<mount>/keys`); `ENGRAM_TEST_BAO_CA` names a
//! PEM file, for https; `ENGRAM_TEST_BAO_TRANSIT` names the Transit mount
//! when it is not `transit`, and `ENGRAM_TEST_BAO_NAMESPACE` the namespace, if
//! one is used. A server a test configures reads the token from the same
//! variable, so the live credential is in the process environment and in no
//! file.
//!
//! A server whose every key OpenBao wraps also records its key table's
//! generation in KV version 2, at `<kv>/data/<transit prefix>key-table`
//! (remediation plan L-1225), its column key generations beside it at
//! `<kv>/data/<transit prefix>key-table-columns` (L-1777), and is refused at
//! boot, by name, without them. `<kv>` is the KV version 2 mount
//! `ENGRAM_TEST_BAO_KV` names, `secret` when it is not set, and a live test's
//! server is told it as its `[keys] anchor_mount` (L-1563). So a test that
//! starts one needs the token to create, read and update
//! `<kv>/data/engram-live-*`, and to read and delete
//! `<kv>/metadata/engram-live-*`, where its guard deletes both records.
//!
//! Test code only. `engram-bao`'s live test includes it as a module, and the
//! server's live tests include the same file by path.

#![allow(dead_code, clippy::disallowed_methods)]

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use engram_bao::{BaoAuth, BaoClient, BaoError, BaoSettings};
use serde_json::json;
use zeroize::Zeroizing;

/// The variable that holds the live token, for a test and for the server it
/// configures.
pub const TOKEN_VAR: &str = "ENGRAM_TEST_BAO_TOKEN";

/// A live OpenBao, and a test's own client of it.
pub struct LiveBao {
    pub address: String,
    pub ca: Option<PathBuf>,
    pub namespace: Option<String>,
    /// The Transit mount.
    pub mount: String,
    /// The KV version 2 mount a live test's server records its key table's
    /// generation in: its `[keys] anchor_mount`.
    pub kv: String,
    pub client: Arc<BaoClient>,
}

/// The live OpenBao the variables name, or `None`, said as a SKIP, when
/// `ENGRAM_TEST_BAO_ADDR` is not set.
pub fn from_env() -> Option<LiveBao> {
    let Ok(address) = std::env::var("ENGRAM_TEST_BAO_ADDR") else {
        eprintln!("SKIP: ENGRAM_TEST_BAO_ADDR is not set, so no live OpenBao was exercised");
        return None;
    };
    let address = address.trim_end_matches('/').to_string();
    let token = std::env::var(TOKEN_VAR).expect("ENGRAM_TEST_BAO_TOKEN with ENGRAM_TEST_BAO_ADDR");
    let ca = std::env::var("ENGRAM_TEST_BAO_CA").ok().map(PathBuf::from);
    let namespace = std::env::var("ENGRAM_TEST_BAO_NAMESPACE").ok();
    let client = BaoClient::connect(BaoSettings {
        address: address.clone(),
        namespace: namespace.clone(),
        ca_pem: ca.as_ref().map(|p| std::fs::read(p).expect("ENGRAM_TEST_BAO_CA")),
        auth: BaoAuth::Token(Zeroizing::new(token)),
        timeout: Duration::from_secs(10),
    })
    .expect("connect to the live OpenBao");
    Some(LiveBao {
        address,
        ca,
        namespace,
        mount: std::env::var("ENGRAM_TEST_BAO_TRANSIT").unwrap_or_else(|_| "transit".into()),
        kv: std::env::var("ENGRAM_TEST_BAO_KV").unwrap_or_else(|_| "secret".into()),
        client,
    })
}

/// The names of per-realm Transit keys under `prefix`: each of `realms`' own,
/// `<prefix><realm>`, and each `(realm, namespace)`'s own,
/// `<prefix><realm>-ns-<namespace>`.
pub fn per_realm(prefix: &str, realms: &[u32], namespaces: &[(u32, u32)]) -> Vec<String> {
    let own = realms.iter().map(|r| format!("{prefix}{r}"));
    let namespaces = namespaces.iter().map(|(r, ns)| format!("{prefix}{r}-ns-{ns}"));
    own.chain(namespaces).collect()
}

/// `p` as a TOML literal string.
fn lit(p: &Path) -> String {
    format!("'{}'", p.display())
}

impl LiveBao {
    /// The `[bao]` section that connects a server to it, the token named by
    /// its variable, with `extra` lines (`verify_every_secs = 1`, say) in it.
    pub fn section_with(&self, extra: &str) -> String {
        let mut t = format!("[bao]\naddress = \"{}\"\n{extra}", self.address);
        if let Some(ns) = &self.namespace {
            t.push_str(&format!("namespace = \"{ns}\"\n"));
        }
        if let Some(ca) = &self.ca {
            t.push_str(&format!("ca = {}\n", lit(ca)));
        }
        t.push_str(&format!("[bao.auth]\nmethod = \"token\"\ntoken = 'env:{TOKEN_VAR}'\n"));
        t
    }

    /// The `[bao]` section that connects a server to it.
    pub fn section(&self) -> String {
        self.section_with("")
    }

    /// The `anchor_mount` line of a server's `[keys]` section: the KV mount
    /// it records its key table's generation in.
    pub fn anchor_line(&self) -> String {
        format!("anchor_mount = \"{}\"\n", self.kv)
    }

    /// Transit key `key` as the live OpenBao reads it: a 404 is the key gone.
    pub fn read_key(&self, key: &str) -> Result<serde_json::Value, BaoError> {
        self.client.request("GET", &format!("{}/keys/{key}", self.mount), None)
    }

    /// Whether Transit key `key` is on the live OpenBao: it reads, or it
    /// reads 404. Any other answer fails the test, naming `why`.
    pub fn has_key(&self, key: &str, why: &str) -> bool {
        match self.read_key(key) {
            Ok(_) => true,
            Err(BaoError::NotFound(_)) => false,
            Err(e) => panic!("{why}: {key} could not be read on the live OpenBao: {e}"),
        }
    }

    /// Transit key `key` is on the live OpenBao.
    pub fn holds(&self, key: &str, why: &str) {
        if let Err(e) = self.read_key(key) {
            panic!("{why}: {key} does not read on the live OpenBao: {e}");
        }
    }

    /// Transit key `key` is gone from the live OpenBao: it reads 404.
    pub fn lacks(&self, key: &str, why: &str) {
        match self.read_key(key) {
            Err(BaoError::NotFound(_)) => {}
            other => panic!("{why}: {key} still reads on the live OpenBao, not 404: {other:?}"),
        }
    }

    /// Make Transit key `key` on the live mount, as a tenant makes its own.
    pub fn create_key(&self, key: &str) {
        let made = self.client.request(
            "POST",
            &format!("{}/keys/{key}", self.mount),
            Some(json!({ "type": "aes256-gcm96" })),
        );
        if let Err(e) = made {
            panic!("make {key} on the live OpenBao: {e}");
        }
    }

    /// A guard that deletes, when the test ends however it ends, each of
    /// `named` and every other Transit key under `prefix`.
    pub fn leftovers(&self, prefix: &str, named: &[String]) -> Leftovers {
        Leftovers::new(Arc::clone(&self.client), &self.mount, prefix, named)
    }
}

/// The Transit keys a live test makes under its prefix, deleted when the test
/// ends however it ends, so a run that fails part way leaves none of them on
/// the live mount.
///
/// Each key the test names is deleted by name, which needs nothing beyond the
/// test policy's own keys. Then the mount's list is swept for any other key
/// under the prefix, which needs `list` on `<mount>/keys`. A list the token
/// may not read is not an empty mount: it is said, naming the mount and the
/// prefix, since a key left there is what the guard is for. A prefix belongs
/// to one test: one that began another test's prefix would sweep up that
/// test's keys while it runs.
///
/// The KV version 2 secrets a test's servers write under the prefix — the
/// key table's generation a server whose every key OpenBao wraps records —
/// are named to it with [`Leftovers::and_secrets`], and deleted by name, every
/// version and the metadata with them.
pub struct Leftovers {
    client: Arc<BaoClient>,
    mount: String,
    prefix: String,
    named: Vec<String>,
    secrets: Vec<String>,
}

impl Leftovers {
    /// The guard of the keys under `prefix` on `mount`, `named` among them.
    pub fn new(client: Arc<BaoClient>, mount: &str, prefix: &str, named: &[String]) -> Leftovers {
        for key in named {
            assert!(key.starts_with(prefix), "{key} is not under the test's prefix {prefix}");
        }
        Leftovers {
            client,
            mount: mount.to_string(),
            prefix: prefix.to_string(),
            named: named.to_vec(),
            secrets: Vec::new(),
        }
    }

    /// The guard, deleting too each KV version 2 secret of `data_paths`
    /// (`<kv mount>/data/<name>`, each name under the test's prefix) when the
    /// test ends — and beside each, the secret a key table's record keeps its
    /// column key generations in, `<name>-columns` (L-1777), whether the
    /// server wrote one or not.
    pub fn and_secrets(mut self, data_paths: &[String]) -> Leftovers {
        for path in data_paths {
            let name = path.split_once("/data/").map(|(_, n)| n);
            assert!(
                name.is_some_and(|n| n.starts_with(&self.prefix)),
                "{path} is not a KV version 2 secret under the test's prefix {}",
                self.prefix
            );
            self.secrets.push(path.clone());
            self.secrets.push(format!("{path}-columns"));
        }
        self
    }

    /// Delete the KV version 2 secret at `data_path`, every version and its
    /// metadata, unless it is gone already.
    fn delete_secret(&self, data_path: &str) -> Result<(), BaoError> {
        let metadata = data_path.replacen("/data/", "/metadata/", 1);
        match self.client.request("DELETE", &metadata, None) {
            Ok(_) | Err(BaoError::NotFound(_)) => Ok(()),
            Err(e) => Err(e),
        }
    }

    /// The keys on the live mount under the prefix, or why the mount's list
    /// could not be read. A mount holding no key answers its list with a 404,
    /// and only that is an empty mount.
    pub fn listed(&self) -> Result<Vec<String>, BaoError> {
        let listed = match self.client.request("LIST", &format!("{}/keys", self.mount), None) {
            Ok(v) => v,
            Err(BaoError::NotFound(_)) => return Ok(Vec::new()),
            Err(e) => return Err(e),
        };
        Ok(listed["data"]["keys"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(serde_json::Value::as_str)
            .filter(|k| k.starts_with(&self.prefix))
            .map(str::to_string)
            .collect())
    }

    /// Delete Transit key `key`, unless it is gone already.
    fn delete(&self, key: &str) -> Result<(), BaoError> {
        match self.client.request("GET", &format!("{}/keys/{key}", self.mount), None) {
            Err(BaoError::NotFound(_)) => return Ok(()),
            Err(e) => return Err(e),
            Ok(_) => {}
        }
        self.client.request(
            "POST",
            &format!("{}/keys/{key}/config", self.mount),
            Some(json!({ "deletion_allowed": true })),
        )?;
        self.client.request("DELETE", &format!("{}/keys/{key}", self.mount), None)?;
        Ok(())
    }
}

impl Drop for Leftovers {
    fn drop(&mut self) {
        for path in &self.secrets {
            if let Err(e) = self.delete_secret(path) {
                eprintln!("NOTE: the secret {path} was not deleted from the live OpenBao: {e}");
            }
        }
        for key in &self.named {
            if let Err(e) = self.delete(key) {
                eprintln!("NOTE: {key} was not deleted from the live OpenBao: {e}");
            }
        }
        match self.listed() {
            Ok(left) => {
                for key in left {
                    if let Err(e) = self.delete(&key) {
                        eprintln!("NOTE: {key} was not deleted from the live OpenBao: {e}");
                    }
                }
            }
            Err(e) => eprintln!(
                "NOTE: the keys on the live OpenBao's {mount} could not be listed, so a key under {prefix} that \
                 this test did not name may be left there (the sweep needs `list` on {mount}/keys): {e}",
                mount = self.mount,
                prefix = self.prefix,
            ),
        }
    }
}
