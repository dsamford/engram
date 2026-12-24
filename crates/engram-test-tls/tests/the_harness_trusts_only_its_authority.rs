// Real sockets and stand-in servers on threads of their own: what the
// harness's clients accept is the behaviour under test.
#![allow(clippy::disallowed_methods)]
//! The harness's clients trust the test binary's authority and nothing else,
//! verify the name the server's certificate carries, and refuse a peer that
//! does not speak TLS by name. A harness that accepted any certificate, or
//! carried on over a socket whose handshake failed, would certify every test
//! built on it while testing nothing of TLS.

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::thread::JoinHandle;
use std::time::Duration;

use engram_test_tls::{Authority, Logon, Refused, handshake, pki, stream, stream_over, stream_with};

/// A stand-in server on its own thread: `serve` is handed the one
/// connection it accepts.
fn stand_in<T: Send + 'static>(serve: impl FnOnce(TcpStream) -> T + Send + 'static) -> (SocketAddr, JoinHandle<T>) {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
    let addr = listener.local_addr().expect("addr");
    let handle = std::thread::spawn(move || {
        let (sock, _) = listener.accept().expect("accept");
        serve(sock)
    });
    (addr, handle)
}

/// A TLS stand-in presenting `authority`'s server certificate: its handshake,
/// and then whatever the client sends read until it closes.
fn tls_stand_in(authority: &'static Authority) -> SocketAddr {
    stand_in(move |sock| {
        if let Ok(mut s) = authority.accept(sock) {
            let mut buf = [0u8; 1024];
            while matches!(s.read(&mut buf), Ok(n) if n > 0) {}
        }
    })
    .0
}

#[test]
fn a_server_certificate_from_another_authority_is_refused() {
    let addr = tls_stand_in(Box::leak(Box::new(Authority::new("someone else's authority"))));
    match handshake(addr, pki().client_config()) {
        Ok(_) => panic!("a server certificate another authority issued was accepted"),
        Err(refusal) => assert!(
            matches!(
                refusal.kind,
                Refused::Rejected(rustls::Error::InvalidCertificate(rustls::CertificateError::UnknownIssuer))
            ),
            "refused for the wrong reason: {refusal}"
        ),
    }
}

#[test]
fn a_server_that_does_not_speak_tls_is_refused_by_name() {
    // A plaintext Bolt server: it reads the four bytes of a preamble and
    // answers a Bolt version, as one does.
    let (addr, server) = stand_in(|mut sock| {
        let mut preamble = [0u8; 4];
        let _ = sock.read_exact(&mut preamble);
        let _ = sock.write_all(&[0, 0, 4, 5]);
    });
    let refused = stream(addr)
        .expect_err("the harness took a plaintext peer for a TLS one: it must say the peer did not complete a TLS handshake");
    let said = refused.to_string();
    assert!(
        said.contains("did not complete a TLS handshake") && said.contains(&addr.to_string()),
        "the refusal names neither the handshake nor the peer: {said}"
    );
    server.join().expect("the stand-in");
}

/// A socket opened before the harness is handed it and watched before
/// anything is said on it, as the benchmark's connection scale watches one
/// for the server's close, with timeouts of its opener's own: none is the
/// handshake's.
fn opened(addr: SocketAddr) -> TcpStream {
    let sock = TcpStream::connect(addr).expect("connect");
    sock.set_read_timeout(Some(OPENERS_READ_TIMEOUT)).expect("the opener's read timeout");
    sock.set_write_timeout(Some(OPENERS_WRITE_TIMEOUT)).expect("the opener's write timeout");
    sock
}

/// The read timeout [`opened`] sets, which a session begun over its socket
/// keeps.
const OPENERS_READ_TIMEOUT: Duration = Duration::from_secs(30);
/// The write timeout [`opened`] sets, unlike its read timeout and unlike the
/// handshake's, which a session begun over its socket keeps too.
const OPENERS_WRITE_TIMEOUT: Duration = Duration::from_secs(20);

#[test]
fn a_session_over_a_socket_already_open_is_verified_before_it_is_handed_back() {
    let (addr, server) = stand_in(|sock| {
        let mut s = pki().accept(sock).expect("the server's handshake");
        let mut b = [0u8; 1];
        s.read_exact(&mut b).expect("the client's byte");
        s.write_all(&b).expect("the echo");
    });
    let mut s = stream_over(opened(addr), addr, pki().client_config()).expect("a handshake over the open socket");
    // The handshake is complete when the session is handed back, not begun
    // on its first write: what it negotiated is there to read.
    let negotiated = s.negotiated();
    assert_eq!(negotiated.version, rustls::ProtocolVersion::TLSv1_3, "TLS 1.3 is what the harness negotiates");
    assert_eq!(negotiated.server_chain.len(), 1, "the server presented its certificate");
    assert!(!negotiated.resumed, "a session was resumed, so its chain was not verified");
    assert_eq!(
        s.get_ref().read_timeout().expect("the read timeout"),
        Some(OPENERS_READ_TIMEOUT),
        "the handshake took away the read timeout the socket's opener set"
    );
    assert_eq!(
        s.get_ref().write_timeout().expect("the write timeout"),
        Some(OPENERS_WRITE_TIMEOUT),
        "the handshake took away the write timeout the socket's opener set"
    );
    s.write_all(b"!").expect("write");
    let mut echo = [0u8; 1];
    s.read_exact(&mut echo).expect("the echo");
    assert_eq!(&echo, b"!");
    server.join().expect("the stand-in");
}

#[test]
fn a_socket_already_open_to_a_server_that_does_not_speak_tls_is_refused_by_name() {
    let (addr, server) = stand_in(|mut sock| {
        let mut preamble = [0u8; 4];
        let _ = sock.read_exact(&mut preamble);
        let _ = sock.write_all(&[0, 0, 4, 5]);
    });
    let refused = stream_over(opened(addr), addr, pki().client_config())
        .expect_err("a session over an open socket to a plaintext peer was handed back as a TLS one");
    let said = refused.to_string();
    assert!(
        said.contains("did not complete a TLS handshake") && said.contains(&addr.to_string()),
        "the refusal names neither the handshake nor the peer: {said}"
    );
    server.join().expect("the stand-in");
}

#[test]
fn a_socket_already_open_to_another_authoritys_server_is_refused() {
    let addr = tls_stand_in(Box::leak(Box::new(Authority::new("someone else's authority"))));
    let refused = stream_over(opened(addr), addr, pki().client_config())
        .expect_err("a server certificate another authority issued was accepted over an open socket");
    let said = refused.to_string();
    assert!(said.contains("UnknownIssuer"), "refused for the wrong reason: {said}");
}

#[test]
fn a_socket_connected_somewhere_other_than_the_peer_named_is_refused_by_name() {
    let addr = tls_stand_in(pki());
    let elsewhere: SocketAddr = "127.0.0.1:9".parse().expect("an address");
    let refused = stream_over(opened(addr), elsewhere, pki().client_config())
        .expect_err("a socket was handshaken as a peer it is not connected to");
    let said = refused.to_string();
    assert!(
        said.contains(&addr.to_string()) && said.contains(&elsewhere.to_string()),
        "the refusal names neither where the socket is connected nor the peer it was handed: {said}"
    );
}

#[test]
fn a_certificate_that_does_not_carry_the_name_is_refused() {
    // The binary's own server certificate, asked for by a name it does not
    // carry: the authority is trusted, the name is not.
    let addr = tls_stand_in(pki());
    match handshake((addr, "engram.invalid"), pki().client_config()) {
        Ok(_) => panic!("a certificate for localhost and the loopback addresses was accepted for engram.invalid"),
        Err(refusal) => assert!(
            matches!(
                refusal.kind,
                Refused::Rejected(rustls::Error::InvalidCertificate(
                    rustls::CertificateError::NotValidForName | rustls::CertificateError::NotValidForNameContext { .. }
                ))
            ),
            "refused for the wrong reason: {refusal}"
        ),
    }
}

#[test]
fn connect_negotiates_tls_1_3_with_a_bolt_server() {
    // A stand-in Bolt server over TLS: the version, then SUCCESS to HELLO and
    // to LOGON, which is all a client needs to reach Ready.
    let (addr, server) = stand_in(|sock| {
        let mut s = pki().accept(sock).expect("the server's handshake");
        let mut preamble = [0u8; 20];
        s.read_exact(&mut preamble).expect("the Bolt preamble");
        s.write_all(&[0, 0, 8, 5]).expect("the version");
        for _ in ["HELLO", "LOGON"] {
            // One message: chunks up to the empty one that ends it.
            loop {
                let mut h = [0u8; 2];
                s.read_exact(&mut h).expect("a chunk header");
                let size = usize::from(u16::from_be_bytes(h));
                if size == 0 {
                    break;
                }
                let mut chunk = vec![0u8; size];
                s.read_exact(&mut chunk).expect("a chunk");
            }
            // SUCCESS {}.
            s.write_all(&[0x00, 0x03, 0xB1, 0x70, 0xA0, 0x00, 0x00]).expect("SUCCESS");
        }
        s.version()
    });
    let (client, negotiated) = engram_test_tls::connect_checked(addr, Logon::None).expect("the client reaches Ready");
    assert_eq!(negotiated.version, rustls::ProtocolVersion::TLSv1_3, "TLS 1.3 is what the harness negotiates");
    assert!(!negotiated.resumed, "a session was resumed, so its chain was not verified");
    assert_eq!(negotiated.server_chain.len(), 1, "the server presented its certificate");
    drop(client);
    assert_eq!(server.join().expect("the stand-in"), Some(rustls::ProtocolVersion::TLSv1_3));
}

#[test]
fn mutual_tls_with_a_client_identity_completes_against_the_server_configuration() {
    let identity = pki().client_identity("worker", Some("spiffe://engram.test/worker"), 7);
    let (addr, server) = stand_in(|sock| {
        let mut s = pki().accept(sock).expect("the server's handshake");
        let mut b = [0u8; 1];
        s.read_exact(&mut b).expect("the client's byte");
        s.write_all(&b).expect("the echo");
        s.client_chain()
    });
    let mut s = stream_with(addr, pki().client_config_as(&identity)).expect("a mutual TLS handshake");
    s.write_all(b"!").expect("write");
    let mut echo = [0u8; 1];
    s.read_exact(&mut echo).expect("the echo");
    assert_eq!(&echo, b"!");
    let presented = server.join().expect("the stand-in");
    assert_eq!(presented, vec![identity.der.clone()], "the server verified the client's certificate");
}
