#![allow(clippy::disallowed_methods)]
//! An embedding provider whose certificate its configured authority issued
//! over a public key webpki distrusts is refused by the provider's client, for
//! that key, and the refusal says why (RUSTSEC-2026-0382, ledger L-1888).
//!
//! The provider's client (`embed::agent_for`) verifies the provider with the
//! roots `--embed-provider`'s authority names, through rustls and webpki, as
//! the identity providers' and OpenBao's clients do (L-1809). A real path
//! through one of the emSign intermediates needs its private key to sign the
//! leaf; this one needs none, since webpki asks its list of every certificate
//! on the path, the leaf's first, before it checks a signature, and the client
//! checks the chain before the handshake's signature over it: the stand-in
//! signs its handshake with a P-384 key of its own. The same authority's
//! certificate over a key the stand-in holds, beside it, is answered: the
//! refusal is the key's, not the authority's.

use std::io::{Read, Write};
use std::net::TcpListener;
use std::sync::Arc;
use std::time::Duration;

use engram_server::embed::{ProviderSettings, agent_for};

/// The public key of one of the intermediates RUSTSEC-2026-0382 names, as
/// webpki lists it (`EMOVTLSCAG3B.spki.der`): a P-384 key's
/// SubjectPublicKeyInfo, whose contents webpki's file holds without the outer
/// SEQUENCE header (`30 76`), which is put back here. Public data, as any
/// certificate carrying it shows it; the client-certificate test and the
/// identity providers' and OpenBao's clients' tests hold the same key.
const DISTRUSTED_SPKI: [u8; 120] = [
    0x30, 0x76, 0x30, 0x10, 0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01, 0x06, 0x05, 0x2b, 0x81, 0x04,
    0x00, 0x22, 0x03, 0x62, 0x00, 0x04, 0x73, 0x89, 0x7a, 0xa0, 0xeb, 0x3c, 0xfd, 0xca, 0x8b, 0x12, 0x40, 0x2f,
    0xfa, 0xf0, 0xab, 0xc4, 0xe1, 0x21, 0x2b, 0xaf, 0x8d, 0xee, 0x77, 0x8a, 0xc9, 0xee, 0x2d, 0x6d, 0xb8, 0x3f,
    0xac, 0x28, 0x0c, 0x5e, 0x05, 0x63, 0x8a, 0xe7, 0xa2, 0xac, 0xd7, 0x1c, 0x32, 0x2a, 0x8e, 0x36, 0x1c, 0xde,
    0xb9, 0xf6, 0x9c, 0x43, 0x02, 0xb9, 0xdd, 0x8d, 0x73, 0xd1, 0xcc, 0x6c, 0xaa, 0xb2, 0xcc, 0x0a, 0xee, 0x4e,
    0x21, 0x6c, 0xe9, 0x79, 0xdd, 0x51, 0x8a, 0x4a, 0xf4, 0xb6, 0x26, 0xe5, 0x68, 0x4c, 0xdd, 0x65, 0x80, 0x37,
    0xed, 0x0c, 0x85, 0x4e, 0x4c, 0xc1, 0x2f, 0x4c, 0xf8, 0x64, 0x6d, 0x0d,
];

/// A provider on loopback presenting `cert` and signing its handshakes with
/// `signer`, whichever key `cert` holds, answering every request it reads
/// with `200 ok`: its address.
fn provider(cert: rustls::pki_types::CertificateDer<'static>, signer: &rcgen::KeyPair) -> String {
    use rustls::pki_types::PrivateKeyDer;
    use rustls::pki_types::pem::PemObject;
    use rustls::sign::{CertifiedKey, SingleCertAndKey};
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let key = PrivateKeyDer::from_pem_slice(signer.serialize_pem().as_bytes()).expect("the signer's key");
    let signing = provider.key_provider.load_private_key(key).expect("a signing key");
    let config = Arc::new(
        rustls::ServerConfig::builder_with_provider(provider)
            .with_protocol_versions(rustls::DEFAULT_VERSIONS)
            .expect("the ring provider offers these versions")
            .with_no_client_auth()
            .with_cert_resolver(Arc::new(SingleCertAndKey::from(CertifiedKey::new(vec![cert], signing)))),
    );
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
    let addr = listener.local_addr().expect("addr");
    std::thread::spawn(move || {
        for socket in listener.incoming() {
            let Ok(mut socket) = socket else { continue };
            let config = Arc::clone(&config);
            std::thread::spawn(move || {
                let _ = socket.set_read_timeout(Some(Duration::from_secs(10)));
                let Ok(mut tls) = rustls::ServerConnection::new(config) else { return };
                while tls.is_handshaking() {
                    if tls.complete_io(&mut socket).is_err() {
                        return;
                    }
                }
                let mut stream = rustls::StreamOwned::new(tls, socket);
                let mut asked = Vec::new();
                let mut buf = [0u8; 1024];
                while !asked.windows(4).any(|w| w == b"\r\n\r\n") {
                    match stream.read(&mut buf) {
                        Ok(0) | Err(_) => return,
                        Ok(n) => asked.extend_from_slice(&buf[..n]),
                    }
                }
                let _ = stream.write_all(b"HTTP/1.1 200 OK\r\ncontent-length: 2\r\nconnection: close\r\n\r\nok");
                let _ = stream.flush();
            });
        }
    });
    format!("https://127.0.0.1:{}", addr.port())
}

#[test]
fn an_embedding_provider_whose_certificate_holds_a_distrusted_key_is_refused_by_name() {
    let mut p = rcgen::CertificateParams::new(Vec::<String>::new()).expect("the authority's parameters");
    p.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
    p.key_usages = vec![rcgen::KeyUsagePurpose::KeyCertSign, rcgen::KeyUsagePurpose::DigitalSignature];
    p.distinguished_name.push(rcgen::DnType::CommonName, "the embedding provider's authority");
    let ca = rcgen::CertifiedIssuer::self_signed(p, rcgen::KeyPair::generate().expect("a key")).expect("the authority");
    let leaf = |key: &dyn rcgen::PublicKeyData| {
        let mut p = rcgen::CertificateParams::new(Vec::<String>::new()).expect("the provider's parameters");
        p.subject_alt_names = vec![rcgen::SanType::IpAddress("127.0.0.1".parse().expect("an address"))];
        p.distinguished_name.push(rcgen::DnType::CommonName, "embed-pod");
        p.extended_key_usages = vec![rcgen::ExtendedKeyUsagePurpose::ServerAuth];
        p.signed_by(&key, &ca).expect("the authority signs the provider's certificate").der().clone()
    };
    let settings = |url: String| ProviderSettings {
        name: "embed-pod".into(),
        url,
        space: "bgem3@1".into(),
        model: "bge-m3".into(),
        ca_pem: Some(ca.pem()),
        timeout: Duration::from_secs(10),
        batch_max: 16,
        max_inflight: 1,
        rate_per_sec: 100.0,
    };
    let ask = |url: &str| -> Result<u16, String> {
        let agent = agent_for(&settings(url.to_string()))?;
        agent.get(url).call().map(|r| r.status().as_u16()).map_err(|e| e.to_string())
    };

    // The control: the authority's certificate over a key the provider holds.
    let own = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P384_SHA384).expect("a key");
    let trusted = provider(leaf(&own), &own);
    assert_eq!(ask(&trusted), Ok(200), "the control: a provider its configured authority vouches for was refused");

    let distrusted = rcgen::SubjectPublicKeyInfo::from_der(&DISTRUSTED_SPKI).expect("the distrusted key parses");
    let signer = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P384_SHA384).expect("a key");
    let refused = provider(leaf(&distrusted), &signer);
    match ask(&refused) {
        Ok(status) => panic!(
            "a provider whose certificate holds a public key RUSTSEC-2026-0382 distrusts was answered ({status}): a \
             chain through a compromised authority's key verified"
        ),
        Err(why) => assert!(why.contains("CertDistrusted"), "refused, but not for its key: {why}"),
    }
}
