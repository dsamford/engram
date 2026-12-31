#![allow(clippy::disallowed_methods)] // A listener of the test's own.
//! OPENBAO AT `localhost` IS ASKED ON THIS MACHINE, at whichever of its two addresses it listens,
//! and is told the host it was configured by.

use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpListener;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use engram_bao::{BaoAuth, BaoClient, BaoSettings};
use zeroize::Zeroizing;

/// This machine's two addresses, a port of its choice at each.
const HERE: &str = "127.0.0.1:0";
const THERE: &str = "[::1]:0";

/// A listener at `at` alone, which answers with `said` and keeps each request's `Host`. `None` where
/// this machine has no such address.
struct Listener {
    port: u16,
    hosts: Arc<Mutex<Vec<String>>>,
}

impl Listener {
    fn saying(at: &str, said: String) -> Option<Listener> {
        let listener = match TcpListener::bind(at) {
            Ok(listener) => listener,
            Err(e) => {
                // Set where every test is to run.
                let must = std::env::var("ENGRAM_TEST_REQUIRE_IPV6").as_deref() == Ok("1");
                assert!(!must, "NOT RUN: this machine has no {at} to listen on: {e}");
                eprintln!("PASSED OVER: this machine has no {at} to listen on: {e}");
                return None;
            }
        };
        let port = listener.local_addr().expect("its address").port();
        let hosts: Arc<Mutex<Vec<String>>> = Arc::default();
        let seen = Arc::clone(&hosts);
        std::thread::spawn(move || {
            for mut socket in listener.incoming().flatten() {
                let mut from = BufReader::new(socket.try_clone().expect("the socket"));
                let (mut body, mut host, mut line) = (0u64, String::new(), String::new());
                while from.read_line(&mut line).is_ok_and(|n| n > 2) {
                    match line.split_once(':') {
                        Some((name, value)) if name.eq_ignore_ascii_case("content-length") => {
                            body = value.trim().parse().unwrap_or(0);
                        }
                        Some((name, value)) if name.eq_ignore_ascii_case("host") => host = value.trim().to_string(),
                        _ => {}
                    }
                    line.clear();
                }
                let _ = from.take(body).read_to_end(&mut Vec::new());
                seen.lock().expect("the hosts").push(host);
                let _ = socket.write_all(said.as_bytes());
            }
        });
        Some(Listener { port, hosts })
    }

    fn hosts(&self) -> Vec<String> {
        self.hosts.lock().expect("the hosts").clone()
    }
}

fn json(body: &str) -> String {
    format!(
        "HTTP/1.1 200 OK\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{body}",
        body.len()
    )
}

/// A secret read from an OpenBao that listens at `at`, by the name `localhost`: false where this
/// machine has no such address.
fn read_at(at: &str) -> bool {
    let said = json("{\"data\": {\"ttl\": 0, \"renewable\": false, \"data\": {\"a\": \"b\"}}}");
    let Some(bao) = Listener::saying(at, said) else {
        return false;
    };
    let client = BaoClient::connect(BaoSettings {
        address: format!("http://localhost:{}", bao.port),
        namespace: None,
        ca_pem: None,
        auth: BaoAuth::Token(Zeroizing::new("root".into())),
        timeout: Duration::from_secs(20),
    });
    let client = client.unwrap_or_else(|e| panic!("an OpenBao at the other address isn't reached: {at}: {e}"));
    assert_eq!(client.kv_read("secret/data/one", "a").expect("a secret").as_slice(), b"b");
    let own = format!("localhost:{}", bao.port);
    assert_eq!(bao.hosts(), [own.clone(), own], "OpenBao was told another host than its own");
    true
}

#[test]
fn openbao_at_localhost_is_told_its_own_host() {
    assert!(read_at(HERE), "every machine has it");
}

#[test]
fn openbao_that_listens_at_the_other_address_alone_is_reached_by_its_own_name() {
    read_at(THERE);
}
