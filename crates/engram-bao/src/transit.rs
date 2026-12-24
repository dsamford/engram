//! OpenBao Transit as a key custodian (security milestone §6.1): the root key
//! never lands on this node. A tenant key is wrapped by asking Transit to
//! encrypt it, and unwrapped by asking Transit to decrypt it, with the key's
//! identity as associated data — so a wrapping moved to another realm or
//! generation does not decrypt.
//!
//! **Two ways to name the Transit key.**
//!
//! - **One per realm** (`engram-realm-7`, under a configured prefix), created
//!   by the first wrap for the realm, and **one per namespace** of the realm
//!   for that namespace's own key and its graph's column keys
//!   (`engram-realm-7-ns-1`), created by the namespace's first wrap
//!   (remediation plan NEW-3, L-864). A realm's shred deletes the realm's and
//!   every namespace's, and `DROP NAMESPACE` the namespace's, so a backup of
//!   the key table taken before either no longer unwraps what those Transit
//!   keys wrapped — a dropped graph's column keys among it, whose blind-index
//!   tags would otherwise confirm a guessed value in its old files. A
//!   namespace's key wrapped by its realm's Transit key would outlive its drop
//!   in every such backup: OpenBao deletes a whole key, never one derivation
//!   context of it.
//! - **A fixed key**, the customer's own: a tenant that holds its keys binds
//!   its realm to a Transit key in its own OpenBao, under its own policy. This
//!   server never creates or deletes that key, so it wraps the realm's
//!   namespaces' keys too, and a namespace's drop deletes nothing there. The
//!   tenant revokes this server's access whenever it chooses, and the realm
//!   goes offline — `Unavailable`, never destroyed — until access is
//!   restored.
//!
//! Rotation of the root is OpenBao's: `transit/keys/<name>/rotate`. Older
//! versions keep decrypting until the operator raises the key's minimum
//! decryption version, and every wrapping records the version that made it.

use std::sync::Arc;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as B64;
use engram_crypto::{Custodian, KeyError, KeyId, KeyMaterial, STABLE_EPOCH, WrappedKey};
use engram_key::Realm;
use engram_observe::{counted, sometimes};
use serde_json::json;
use zeroize::Zeroizing;

use crate::client::{BaoClient, BaoError};

/// Which Transit key wraps a realm's keys.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TransitKey {
    /// `<prefix><realm>`, one per realm, created on first use and deleted by
    /// the realm's shred.
    PerRealm {
        /// The name prefix, `engram-realm-` by default.
        prefix: String,
    },
    /// One named key the customer holds: never created, never deleted here.
    Fixed(String),
}

/// OpenBao Transit, as a custodian.
pub struct TransitCustodian {
    client: Arc<BaoClient>,
    name: String,
    mount: String,
    key: TransitKey,
    namespace: Option<String>,
    /// Where each call to OpenBao is counted, when the caller counts them.
    calls: Option<Arc<std::sync::atomic::AtomicU64>>,
}

impl TransitCustodian {
    /// A custodian named `name` (recorded in every wrapping, so a row is
    /// always handed back to the custodian that made it) over `client`'s
    /// Transit engine at `mount`.
    pub fn new(client: Arc<BaoClient>, name: impl Into<String>, mount: impl Into<String>, key: TransitKey) -> Self {
        TransitCustodian {
            client,
            name: name.into(),
            mount: mount.into(),
            key,
            namespace: None,
            calls: None,
        }
    }

    /// Count each call this custodian makes to OpenBao in `calls`: what a
    /// ceremony that moves a key table to it reports, and its budget of
    /// calls a row is held to.
    pub fn counting(mut self, calls: Arc<std::sync::atomic::AtomicU64>) -> Self {
        self.calls = Some(calls);
        self
    }

    /// Call Transit in `namespace` — a tenant's own — rather than the
    /// client's.
    pub fn in_namespace(mut self, namespace: Option<String>) -> Self {
        self.namespace = namespace;
        self
    }

    fn call(&self, method: &str, path: &str, body: Option<serde_json::Value>) -> Result<serde_json::Value, BaoError> {
        if let Some(calls) = &self.calls {
            calls.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        }
        match &self.namespace {
            Some(ns) => self.client.request_in(Some(ns), method, path, body),
            None => self.client.request(method, path, body),
        }
    }

    /// The Transit key that wraps `id`: a namespace's own key
    /// ([`KeyId::namespace`]) and its graph's column keys ([`KeyId::column`])
    /// under one of the namespace's own, every other key of the realm — its
    /// generations, its stable key, a column key of the realm as a whole —
    /// under the realm's. A namespace's derived keys are never wrapped.
    fn key_name(&self, id: KeyId) -> String {
        match (&self.key, id.ns) {
            (TransitKey::PerRealm { prefix }, Some(ns)) => format!("{prefix}{}-ns-{}", id.realm.0, ns.0),
            _ => self.realm_key_name(id.realm),
        }
    }

    /// The Transit key that wraps `realm`'s own keys.
    fn realm_key_name(&self, realm: Realm) -> String {
        match &self.key {
            TransitKey::PerRealm { prefix } => format!("{prefix}{}", realm.0),
            TransitKey::Fixed(k) => k.clone(),
        }
    }

    /// The associated data a wrapping is bound to: the key's identity. A
    /// realm's own key binds `realm ‖ epoch` as it always has; a namespace's
    /// key binds its namespace too, under a domain of its own (remediation
    /// plan NEW-3), so one namespace's wrapped key does not unwrap as
    /// another's, even under a fixed key that wraps both.
    fn binding(id: KeyId) -> String {
        let mut b = match id.ns {
            None => b"engram-transit-v1\0".to_vec(),
            Some(_) => b"engram-transit-v2\0".to_vec(),
        };
        b.extend_from_slice(&id.realm.0.to_be_bytes());
        if let Some(ns) = id.ns {
            b.extend_from_slice(&ns.0.to_be_bytes());
        }
        b.extend_from_slice(&id.epoch.0.to_be_bytes());
        B64.encode(b)
    }
}

/// A Transit failure, as the key ring must see it. Only the custodian's own
/// positive statement that a ciphertext does not authenticate is `Refused`;
/// everything else — including a key that is missing, which may be a
/// revoked customer policy or a restore in progress — is `Unavailable`.
fn key_error(e: BaoError) -> KeyError {
    match e {
        BaoError::Refused(d) if d.contains("message authentication failed") => KeyError::Refused,
        other => {
            sometimes!("bao.a transit call was unavailable", true);
            KeyError::Unavailable {
                detail: other.to_string(),
            }
        }
    }
}

impl Custodian for TransitCustodian {
    fn name(&self) -> &str {
        &self.name
    }

    fn root_epoch(&self) -> u32 {
        // Transit versions its own key and records the version inside every
        // ciphertext; its rotation is OpenBao's, not a rewrap of this table.
        0
    }

    fn is_remote(&self) -> bool {
        true
    }

    fn wrap(&self, id: KeyId, material: &KeyMaterial) -> Result<WrappedKey, KeyError> {
        let key = self.key_name(id);
        if let TransitKey::PerRealm { .. } = self.key {
            // Idempotent: creating a key that exists changes nothing.
            self
                .call(
                    "POST",
                    &format!("{}/keys/{key}", self.mount),
                    Some(json!({ "type": "aes256-gcm96" })),
                )
                .map_err(key_error)?;
        }
        let plaintext = Zeroizing::new(B64.encode(material.expose()));
        let v = self
            .call(
                "POST",
                &format!("{}/encrypt/{key}", self.mount),
                Some(json!({ "plaintext": plaintext.as_str(), "associated_data": Self::binding(id) })),
            )
            .map_err(key_error)?;
        let ct = v["data"]["ciphertext"].as_str().ok_or(KeyError::Unavailable {
            detail: "Transit answered an encrypt without a ciphertext".into(),
        })?;
        // The wrap exists only in this process until the key table holds it:
        // a crash here leaves a Transit ciphertext nobody kept, which is
        // harmless — the key it wraps was never used.
        engram_observe::crash_point("bao.between_encrypt_and_return");
        counted!("bao.keys wrapped");
        Ok(WrappedKey {
            custodian: self.name.clone(),
            root_epoch: v["data"]["key_version"].as_u64().unwrap_or(0) as u32,
            bytes: ct.as_bytes().to_vec(),
        })
    }

    fn unwrap(&self, id: KeyId, wrapped: &WrappedKey) -> Result<KeyMaterial, KeyError> {
        let key = self.key_name(id);
        let ct = std::str::from_utf8(&wrapped.bytes).map_err(|_| KeyError::Refused)?;
        let v = self
            .call(
                "POST",
                &format!("{}/decrypt/{key}", self.mount),
                Some(json!({ "ciphertext": ct, "associated_data": Self::binding(id) })),
            )
            .map_err(key_error)?;
        let b64 = v["data"]["plaintext"].as_str().ok_or(KeyError::Unavailable {
            detail: "Transit answered a decrypt without a plaintext".into(),
        })?;
        let bytes = Zeroizing::new(B64.decode(b64).map_err(|_| KeyError::Refused)?);
        let raw: [u8; 32] = bytes.as_slice().try_into().map_err(|_| KeyError::Refused)?;
        counted!("bao.keys unwrapped");
        Ok(KeyMaterial::new(raw))
    }

    fn destroy(&self, id: KeyId) -> Result<(), KeyError> {
        // A namespace's own key goes with the Transit key that wraps it
        // (remediation plan NEW-3): asked by the drop's completion before the
        // key's row becomes a tombstone, and asked again by the next start's
        // if a crash or OpenBao cut that short. That Transit key wraps the
        // namespace's graph's column keys too (L-864), so it goes with the
        // namespace's own key and never with one of them: a column key's
        // drop is its tombstone. Every other key of the realm is wrapped by
        // the realm's Transit key, which its shred deletes; a customer's key
        // is the customer's to delete.
        let (TransitKey::PerRealm { .. }, Some(_)) = (&self.key, id.ns) else {
            return Ok(());
        };
        if id.epoch != STABLE_EPOCH {
            return Ok(());
        }
        if self.delete_key(&self.key_name(id))? {
            sometimes!("bao.a namespace's transit key was deleted with its drop", true);
        }
        Ok(())
    }

    fn destroy_realm(&self, realm: Realm) -> Result<(), KeyError> {
        // A realm's shred ends with its own Transit key: each namespace's
        // went with that namespace's own key, destroyed before it. A
        // customer's key is the customer's to delete.
        let TransitKey::PerRealm { .. } = self.key else {
            return Ok(());
        };
        if self.delete_key(&self.realm_key_name(realm))? {
            sometimes!("bao.a realm's transit key was deleted with its shred", true);
        }
        Ok(())
    }
}

impl TransitCustodian {
    /// The Transit key that wraps `id`, by name: the realm's, or for a
    /// namespace's own key and its graph's column keys the namespace's — what
    /// a change of the key table's custodian looks for before it wraps under
    /// it, and names for the policy that grants it.
    pub fn key_for(&self, id: KeyId) -> String {
        self.key_name(id)
    }

    /// The Transit mount this custodian asks.
    pub fn mount(&self) -> &str {
        &self.mount
    }

    /// Whether Transit holds a key named `key`: a read of it answered, or
    /// answered `404`. Anything else — a refusal, no answer — is the error it
    /// is, never taken for an answer either way.
    pub fn has_key(&self, key: &str) -> Result<bool, KeyError> {
        match self.call("GET", &format!("{}/keys/{key}", self.mount), None) {
            Ok(_) => Ok(true),
            Err(BaoError::NotFound(_)) => Ok(false),
            Err(e) => Err(key_error(e)),
        }
    }

    /// Delete Transit key `key`, which this server made: `true` when this
    /// deleted it, `false` when it was gone already.
    ///
    /// Idempotent (remediation plan NEW-8): a shred or a drop a crash
    /// interrupted after the delete asks again, a ledger re-applies one to a
    /// key table restored from before it, and a key already gone is the
    /// answer each wants. OpenBao answers a config or a delete of a key it
    /// does not have with a 400, not a 404 — "no existing key named …",
    /// "could not delete key; not found" — so a refusal is checked by
    /// reading the key: a 404 there is the key gone (the R3 review of
    /// NEW-8+L10). Any other answer is the refusal it was.
    fn delete_key(&self, key: &str) -> Result<bool, KeyError> {
        match self.call(
            "POST",
            &format!("{}/keys/{key}/config", self.mount),
            Some(json!({ "deletion_allowed": true })),
        ) {
            Ok(_) => {}
            Err(BaoError::NotFound(_)) => {
                counted!("bao.transit keys found already deleted");
                return Ok(false);
            }
            Err(e @ BaoError::Refused(_)) => {
                if self.key_is_gone(key) {
                    counted!("bao.transit keys found already deleted");
                    return Ok(false);
                }
                return Err(key_error(e));
            }
            Err(e) => return Err(key_error(e)),
        }
        match self
            .call("DELETE", &format!("{}/keys/{key}", self.mount), None)
        {
            Ok(_) | Err(BaoError::NotFound(_)) => {
                counted!("bao.transit keys deleted");
                Ok(true)
            }
            Err(e @ BaoError::Refused(_)) => {
                if self.key_is_gone(key) {
                    counted!("bao.transit keys found already deleted");
                    return Ok(false);
                }
                Err(key_error(e))
            }
            Err(e) => Err(key_error(e)),
        }
    }

    /// Whether Transit holds no key named `key`: a read of it answered 404,
    /// as OpenBao answers a read of a key it does not have. Anything else —
    /// the key there, a refusal, no answer — is not "gone".
    fn key_is_gone(&self, key: &str) -> bool {
        matches!(
            self.call("GET", &format!("{}/keys/{key}", self.mount), None),
            Err(BaoError::NotFound(_))
        )
    }
}
