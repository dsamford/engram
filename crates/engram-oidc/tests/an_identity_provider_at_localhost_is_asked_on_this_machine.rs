#![allow(clippy::disallowed_methods)] // A listener of the test's own.
//! AN IDENTITY PROVIDER AT `localhost` IS ASKED ON THIS MACHINE, at whichever of its two addresses it
//! listens, and is told the host it was configured by: for its keys and for an introspection.

#[path = "support/issuer.rs"]
mod issuer;

use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpListener;
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use engram_authz::{Authenticator, Credentials};
use engram_key::Realm;
use engram_oidc::{Introspection, IssuerSettings, OidcAuthenticator, Trust};
use issuer::MockIssuer;
use zeroize::Zeroizing;

const AUD: &str = "a-project";
const ORG: &str = "an-org";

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

/// Whether a token of `idp`'s is taken where its issuer is configured as `tweak` leaves it.
fn taken(idp: &MockIssuer, tweak: impl FnOnce(&mut IssuerSettings)) -> bool {
    let mut settings = IssuerSettings::zitadel(idp.issuer(), vec![AUD.to_string()]);
    tweak(&mut settings);
    let orgs = Arc::new(|_: &str, org: &str| (org == ORG).then_some(Realm(7)));
    let a = OidcAuthenticator::new(vec![settings], &Trust::default(), orgs).expect("configured");
    let now = SystemTime::now().duration_since(UNIX_EPOCH).expect("clock").as_secs();
    let token = idp.token(&serde_json::json!({
        "iss": idp.issuer(),
        "sub": "somebody",
        "aud": [AUD],
        "iat": now,
        "nbf": now,
        "exp": now + 600,
        "urn:zitadel:iam:user:resourceowner:id": ORG,
        format!("urn:zitadel:iam:org:project:{AUD}:roles"): { "reader": { ORG: "org.example" } },
    }));
    a.authenticate(&Credentials::Bearer { token: &token }, now * 1000).is_ok()
}

/// A provider that listens at `at`, asked by the name `localhost` whether a token stands and for its
/// keys: false where this machine has no such address.
fn asked_at(at: &str) -> bool {
    let idp = MockIssuer::start();
    assert!(taken(&idp, |_| ()), "THE CONTROL: its token is taken");
    let Some(whether) = Listener::saying(at, json("{\"active\": true}")) else {
        return false;
    };
    let asks = Introspection {
        endpoint: format!("http://localhost:{}/active", whether.port),
        client_id: "engram".into(),
        client_secret: Zeroizing::new("secret".into()),
        cache: Duration::from_millis(200),
    };
    assert!(taken(&idp, |s| s.introspection = Some(asks)), "a provider isn't reached at {at}");
    let own = |listener: &Listener| format!("localhost:{}", listener.port);
    assert_eq!(whether.hosts(), [own(&whether)], "a provider was told another host than its own");

    let keys = Listener::saying(at, json("{\"keys\": []}")).expect("another one");
    assert!(!taken(&idp, |s| s.jwks_uri = Some(format!("http://localhost:{}/keys", keys.port))), "it has no keys");
    let hosts = keys.hosts();
    assert!(!hosts.is_empty(), "a provider isn't reached for its keys at {at}");
    assert!(hosts.iter().all(|host| *host == own(&keys)), "a provider was told another host than its own: {hosts:?}");
    true
}

#[test]
fn a_provider_at_localhost_is_told_its_own_host() {
    assert!(asked_at(HERE), "every machine has it");
}

#[test]
fn a_provider_that_listens_at_the_other_address_alone_is_reached_by_its_own_name() {
    asked_at(THERE);
}
