//! A client certificate's chain that holds a public key the verifier
//! distrusts is refused, by name (RUSTSEC-2026-0382, ledger L-1764).
//!
//! rustls-webpki before 0.103.16 accepted a certificate path through the
//! emSign intermediates whose private keys are now public, wherever the
//! configured anchors allowed one: whoever holds those keys could issue a
//! certificate for any name or any client under the root that trusts them.
//! 0.103.16 refuses every path that holds one of their public keys, the
//! leaf's included, before it checks a signature. Engram verifies a client's
//! chain with it twice: in rustls's handshake verifier, and again in
//! [`TlsServing::admit`], which a resumed session's kept chain is held to and
//! which names the authority a path ends at.
//!
//! A path through a real such intermediate needs the intermediate's private
//! key to sign its leaf. The leaf is on the path too, and the list is asked of
//! it first, so a client certificate that carries one of those public keys,
//! issued by the configured authority, meets the same refusal at the same
//! check. Under 0.103.15 it was admitted.

use engram_server::config::SecurityConfig;
use engram_server::tls::TlsServing;
use engram_test_tls::{ClientAuth, pki};
use rcgen::{CertificateParams, DnType, ExtendedKeyUsagePurpose, SerialNumber, SubjectPublicKeyInfo};

/// The public key of one of the intermediates the advisory names, as webpki
/// lists it (`EMOVTLSCAG3B.spki.der`): a P-384 key's SubjectPublicKeyInfo,
/// whose contents webpki's file holds without the outer SEQUENCE header
/// (`30 76`), which is put back here. Public data, as any certificate
/// carrying it shows it.
const DISTRUSTED_SPKI: [u8; 120] = [
    0x30, 0x76, 0x30, 0x10, 0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01, 0x06, 0x05, 0x2b, 0x81, 0x04,
    0x00, 0x22, 0x03, 0x62, 0x00, 0x04, 0x73, 0x89, 0x7a, 0xa0, 0xeb, 0x3c, 0xfd, 0xca, 0x8b, 0x12, 0x40, 0x2f,
    0xfa, 0xf0, 0xab, 0xc4, 0xe1, 0x21, 0x2b, 0xaf, 0x8d, 0xee, 0x77, 0x8a, 0xc9, 0xee, 0x2d, 0x6d, 0xb8, 0x3f,
    0xac, 0x28, 0x0c, 0x5e, 0x05, 0x63, 0x8a, 0xe7, 0xa2, 0xac, 0xd7, 0x1c, 0x32, 0x2a, 0x8e, 0x36, 0x1c, 0xde,
    0xb9, 0xf6, 0x9c, 0x43, 0x02, 0xb9, 0xdd, 0x8d, 0x73, 0xd1, 0xcc, 0x6c, 0xaa, 0xb2, 0xcc, 0x0a, 0xee, 0x4e,
    0x21, 0x6c, 0xe9, 0x79, 0xdd, 0x51, 0x8a, 0x4a, 0xf4, 0xb6, 0x26, 0xe5, 0x68, 0x4c, 0xdd, 0x65, 0x80, 0x37,
    0xed, 0x0c, 0x85, 0x4e, 0x4c, 0xc1, 0x2f, 0x4c, 0xf8, 0x64, 0x6d, 0x0d,
];

/// What a server presenting the test authority's certificate, and asking
/// for a client certificate that authority issued, verifies a client's chain
/// with: its TLS configuration, built from its configuration file's
/// `[tls]`, as a boot builds it.
fn serving() -> TlsServing {
    let text = format!(
        "[auth]\nmode = \"off\"\n\n{}{}",
        pki().tls_section(),
        pki().client_auth_lines(ClientAuth::Required)
    );
    let sec = SecurityConfig::parse(&text).expect("the test configuration parses");
    engram_server::tls::server_config(sec.tls.as_ref().expect("[tls]")).expect("the TLS configuration builds")
}

/// A client certificate the configured authority issued, valid for client
/// authentication, carrying a distrusted key, is refused, and the refusal
/// says why. The authority's own client certificate, beside it, is admitted:
/// the refusal is the key's, not the authority's.
#[test]
fn a_client_certificate_holding_a_distrusted_key_is_refused_by_name() {
    let serving = serving();
    let own = pki().client_identity("worker", None, 7);
    if let Err(e) = serving.admit(std::slice::from_ref(&own.der)) {
        panic!("the authority's own client certificate was refused: {}", e.cause());
    }

    let key = SubjectPublicKeyInfo::from_der(&DISTRUSTED_SPKI).expect("the distrusted key parses");
    let mut p = CertificateParams::new(Vec::<String>::new()).expect("the client's parameters");
    p.distinguished_name.push(DnType::CommonName, "holder of a distrusted key");
    p.serial_number = Some(SerialNumber::from(8u64));
    p.extended_key_usages = vec![ExtendedKeyUsagePurpose::ClientAuth];
    let cert = p.signed_by(&key, pki().issuer()).expect("the authority signs the client's certificate");

    match serving.admit(std::slice::from_ref(cert.der())) {
        Ok(_) => panic!(
            "a client certificate holding a public key RUSTSEC-2026-0382 distrusts was admitted: a chain through a \
             compromised authority's key verified"
        ),
        Err(e) => {
            assert!(format!("{e:?}").contains("CertDistrusted"), "refused, but not for its key: {e:?}");
            assert!(e.cause().contains("distrusted"), "the refusal does not say why: {}", e.cause());
            assert!(e.recorded(false).contains("distrusted"), "the audit record does not say why: {}", e.recorded(false));
            assert!(e.recorded(true).contains("distrusted"), "the audit record does not say why: {}", e.recorded(true));
        }
    }
}
