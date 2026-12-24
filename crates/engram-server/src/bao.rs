//! The server's OpenBao wiring (security milestone §6.1–§6.2): one
//! authenticated client per configured connection, the custodians the key
//! ring is built with, `bao:` references, and server certificates from PKI
//! renewed before they expire.
//!
//! **One login per connection per process.** Every piece of the server that
//! talks to one OpenBao shares a client, keyed by the connection's settings,
//! so the renewal thread is started once and a restart of one subsystem never
//! logs in twice.
//!
//! **Certificates renew at two thirds of their lifetime.** The renewal keeps
//! serving the current certificate when OpenBao cannot sign, and retries;
//! only an expired certificate stops new handshakes — fail closed at the last
//! possible moment, not the first. It runs on the thread that watches the
//! TLS configuration's files ([`crate::tls::start_reloader`]), so a client
//! authority or revocation list replaced is served at the next check, not at
//! the next renewal.

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex, OnceLock};
use std::time::Duration;

use engram_bao::{BaoAuth, BaoClient, BaoSettings, CertRequest, SecretId, TransitCustodian, TransitKey};
use engram_crypto::Custodian;
use engram_observe::counted;
use zeroize::Zeroizing;

use crate::config::{BaoAuthSetting, BaoConnection, KeyCustodian, KeySettings, PkiSettings, SecurityConfig};

/// The custodian name OpenBao Transit wraps the server's own tenant keys
/// under, recorded in every row it wraps.
pub const TRANSIT_CUSTODIAN: &str = "bao";

fn clients() -> &'static Mutex<BTreeMap<String, Arc<BaoClient>>> {
    static CLIENTS: OnceLock<Mutex<BTreeMap<String, Arc<BaoClient>>>> = OnceLock::new();
    CLIENTS.get_or_init(|| Mutex::new(BTreeMap::new()))
}

/// The client for `conn`: connected, authenticated and renewing, shared by
/// every caller in the process.
pub fn client(conn: &BaoConnection) -> Result<Arc<BaoClient>, String> {
    let key = format!("{conn:?}");
    let mut all = clients().lock().unwrap_or_else(|e| e.into_inner());
    if let Some(c) = all.get(&key) {
        return Ok(Arc::clone(c));
    }
    let auth = match &conn.auth {
        BaoAuthSetting::Token(r) => BaoAuth::Token(secret(r)?),
        // Read at every login, not once here: a verifier that hands out
        // single-use secret ids keeps a fresh one where the reference names
        // it, and the next login — a renewal that failed, a token gone —
        // takes that one (the book's follow-up). The first login, below, is
        // the boot's: a reference that cannot be read refuses it.
        BaoAuthSetting::AppRole {
            mount,
            role_id,
            secret_id,
        } => {
            let reference = secret_id.clone();
            BaoAuth::AppRole {
                mount: mount.clone(),
                role_id: role_id.clone(),
                secret_id: SecretId::read_by(move || secret(&reference)),
            }
        }
        BaoAuthSetting::Kubernetes { mount, role, jwt_file } => BaoAuth::Kubernetes {
            mount: mount.clone(),
            role: role.clone(),
            jwt_path: jwt_file.clone(),
        },
    };
    let ca_pem = match &conn.ca {
        Some(p) => Some(std::fs::read(p).map_err(|e| format!("bao.ca {}: {e}", p.display()))?),
        None => None,
    };
    let c = BaoClient::connect(BaoSettings {
        address: conn.address.clone(),
        namespace: conn.namespace.clone(),
        ca_pem,
        auth,
        timeout: Duration::from_secs(conn.timeout_secs),
    })
    .map_err(|e| format!("OpenBao at {}: {e}", conn.address))?;
    c.start_renewal();
    all.insert(key, Arc::clone(&c));
    Ok(c)
}

/// What `r` holds, as an OpenBao credential: its text, trimmed.
fn secret(r: &crate::config::Reference) -> Result<Zeroizing<String>, String> {
    let bytes = Zeroizing::new(r.read().map_err(|e| e.to_string())?);
    Ok(Zeroizing::new(
        String::from_utf8(bytes.to_vec())
            .map_err(|_| "an OpenBao credential is not text".to_string())?
            .trim()
            .to_string(),
    ))
}

/// Connect `sec`'s OpenBao, if it names one, and hand the client to every
/// `bao:` reference the configuration holds. Idempotent.
pub fn connect(sec: &SecurityConfig) -> Result<(), String> {
    if let Some(conn) = &sec.bao {
        let c = client(conn)?;
        let _ = sec.bao_slot.0.set(c);
    }
    Ok(())
}

/// The default custodian, when it is not the built-in keystore, and every
/// customer-held key.
pub type Custodians = (Option<Arc<dyn Custodian>>, Vec<Arc<dyn Custodian>>);

/// The custodians `k` configures: the one that wraps new tenant keys by
/// default — `None` for the built-in keystore, which the caller opens — and
/// every customer-held key, registered by name.
pub fn custodians(k: &KeySettings) -> Result<Custodians, String> {
    let conn = || {
        k.bao
            .as_ref()
            .ok_or_else(|| "OpenBao is named in [keys] but no [bao] connection is configured".to_string())
    };
    let default: Option<Arc<dyn Custodian>> = match &k.custodian {
        KeyCustodian::Keystore => None,
        KeyCustodian::Bao { mount, prefix, .. } => Some(Arc::new(TransitCustodian::new(
            client(conn()?)?,
            TRANSIT_CUSTODIAN,
            mount.clone(),
            TransitKey::PerRealm { prefix: prefix.clone() },
        ))),
    };
    let mut tenants: Vec<Arc<dyn Custodian>> = Vec::new();
    for t in &k.tenants {
        tenants.push(Arc::new(
            TransitCustodian::new(client(conn()?)?, tenant_custodian(&t.name), t.mount.clone(), TransitKey::Fixed(t.key.clone()))
                .in_namespace(t.namespace.clone()),
        ));
    }
    Ok((default, tenants))
}

/// The custodian name a customer-held key is registered under.
pub fn tenant_custodian(name: &str) -> String {
    format!("bao:{name}")
}

/// Have OpenBao PKI sign a certificate for `pki`, and hold it where the TLS
/// configuration reads it. Returns when it expires, in seconds since the
/// epoch.
pub fn issue_tls(pki: &PkiSettings, conn: &BaoConnection) -> Result<u64, String> {
    let c = client(conn)?;
    let issued = engram_bao::issue(
        &c,
        &CertRequest {
            mount: pki.mount.clone(),
            role: pki.role.clone(),
            common_name: pki.common_name.clone(),
            alt_names: pki.alt_names.clone(),
            ttl: pki.ttl.clone(),
        },
    )
    .map_err(|e| format!("OpenBao PKI: {e}"))?;
    pki.chain.set(issued.chain_pem.into_bytes());
    pki.key.set(issued.key_pem.as_bytes().to_vec());
    counted!("server.certificates issued by OpenBao PKI");
    Ok(issued.not_after_secs)
}

/// The renewal of `pki`'s certificate, signed by `conn`'s OpenBao and
/// expiring at `not_after_secs`: at two thirds of its lifetime, by the
/// thread that also watches the TLS configuration's files
/// ([`crate::tls::start_reloader`]), so the two never race to swap the
/// configuration. A failed renewal keeps the current certificate and
/// retries. Each renewal is on the audit trail before a handshake is served
/// under it, as a file's reload is; one the trail does not take is a failed
/// renewal.
pub fn renewal(pki: PkiSettings, conn: BaoConnection, not_after_secs: u64) -> crate::tls::Renewal {
    crate::tls::Renewal {
        issue: Box::new(move || issue_tls(&pki, &conn)),
        not_after_secs,
    }
}
