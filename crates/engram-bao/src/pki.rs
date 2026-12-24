//! Server certificates from OpenBao PKI (security milestone §6.2), by CSR.
//!
//! The private key is generated HERE and never leaves the process: a
//! certificate signing request goes to `pki/sign/<role>`, and the signed
//! chain comes back. `pki/issue` is not used, because it generates the key on
//! the server and returns it — putting the TLS private key on the wire and in
//! OpenBao's audit log.
//!
//! PKI is a separate mount and a separate call from Transit, so certificate
//! issuance and key custody never couple: a PKI outage cannot take a tenant's
//! keys offline, and a Transit outage cannot stop a renewal.

use rcgen::{CertificateParams, DnType, KeyPair};
use serde_json::{Value, json};
use zeroize::Zeroizing;

use crate::client::{BaoClient, BaoError};

/// What to ask for.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CertRequest {
    /// The PKI mount, `pki` by default.
    pub mount: String,
    /// The PKI role that decides what may be issued.
    pub role: String,
    /// The certificate's common name.
    pub common_name: String,
    /// Subject alternative names: DNS names, or IP addresses.
    pub alt_names: Vec<String>,
    /// The lifetime asked for, as OpenBao writes it (`72h`); `None` takes the
    /// role's default.
    pub ttl: Option<String>,
}

/// A signed certificate and its key.
pub struct IssuedCert {
    /// The leaf, then the issuing chain, as PEM.
    pub chain_pem: String,
    /// The private key, as PKCS#8 PEM. Held in memory only.
    pub key_pem: Zeroizing<String>,
    /// When the leaf expires, in seconds since the epoch.
    pub not_after_secs: u64,
}

impl std::fmt::Debug for IssuedCert {
    /// Never prints the key.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("IssuedCert")
            .field("not_after_secs", &self.not_after_secs)
            .finish_non_exhaustive()
    }
}

/// Generate a key, have OpenBao sign a CSR for it, and return both.
pub fn issue(client: &BaoClient, req: &CertRequest) -> Result<IssuedCert, BaoError> {
    let bad = |e: rcgen::Error| BaoError::Misconfigured(format!("the certificate request: {e}"));
    let key = KeyPair::generate().map_err(bad)?;
    let mut params = CertificateParams::new(req.alt_names.clone()).map_err(bad)?;
    params
        .distinguished_name
        .push(DnType::CommonName, req.common_name.clone());
    let csr = params.serialize_request(&key).map_err(bad)?.pem().map_err(bad)?;
    let (ips, dns): (Vec<&String>, Vec<&String>) = req
        .alt_names
        .iter()
        .partition(|n| n.parse::<std::net::IpAddr>().is_ok());
    let join = |v: Vec<&String>| v.into_iter().cloned().collect::<Vec<_>>().join(",");
    let mut body = json!({
        "csr": csr,
        "common_name": req.common_name,
        "alt_names": join(dns),
        "ip_sans": join(ips),
        "format": "pem",
    });
    if let Some(ttl) = &req.ttl {
        body["ttl"] = Value::String(ttl.clone());
    }
    let v = client.request("POST", &format!("{}/sign/{}", req.mount, req.role), Some(body))?;
    let data = &v["data"];
    let leaf = data["certificate"]
        .as_str()
        .ok_or_else(|| BaoError::Misconfigured("PKI answered a signature without a certificate".into()))?;
    let mut chain = leaf.trim().to_string();
    let extra: Vec<&str> = match data["ca_chain"].as_array() {
        Some(a) => a.iter().filter_map(Value::as_str).collect(),
        None => data["issuing_ca"].as_str().into_iter().collect(),
    };
    for c in extra {
        chain.push('\n');
        chain.push_str(c.trim());
    }
    chain.push('\n');
    engram_observe::sometimes!("bao.a certificate was signed from a local key", true);
    engram_observe::counted!("bao.certificates signed");
    Ok(IssuedCert {
        chain_pem: chain,
        key_pem: Zeroizing::new(key.serialize_pem()),
        not_after_secs: data["expiration"].as_u64().unwrap_or(0),
    })
}
