#![allow(clippy::disallowed_methods)] // A listener of the test's own, and the test run again.
//! AN IDENTITY PROVIDER IS ASKED AT ITS OWN ADDRESS AND NOWHERE ELSE: by no
//! proxy where that is this machine, and by no redirect, neither for its
//! discovery document, nor for its keys, nor for an introspection, which carries
//! the client's secret and the token. A listener stands where they must not go,
//! and counts who comes.

#[path = "support/issuer.rs"]
mod issuer;

use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpListener;
use std::process::Command;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering::SeqCst};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use engram_authz::{Authenticator, Credentials};
use engram_key::Realm;
use engram_oidc::{Introspection, IssuerSettings, OidcAuthenticator, Trust};
use issuer::MockIssuer;
use serde_json::json;
use zeroize::Zeroizing;

const AUD: &str = "a-project";
const ORG: &str = "an-org";

/// Answers every request with `said`, and counts those who come.
struct Listener {
    address: String,
    came: Arc<AtomicUsize>,
}

impl Listener {
    fn saying(said: String) -> Listener {
        let listener = TcpListener::bind("127.0.0.1:0").expect("a port");
        let address = listener.local_addr().expect("its address").to_string();
        let came = Arc::new(AtomicUsize::new(0));
        let count = Arc::clone(&came);
        std::thread::spawn(move || {
            for mut socket in listener.incoming().flatten() {
                count.fetch_add(1, SeqCst);
                let mut from = BufReader::new(socket.try_clone().expect("the socket"));
                let mut body = 0usize;
                let mut line = String::new();
                while from.read_line(&mut line).is_ok_and(|n| n > 2) {
                    if let Some((name, value)) = line.split_once(':') {
                        if name.eq_ignore_ascii_case("content-length") {
                            body = value.trim().parse().unwrap_or(0);
                        }
                    }
                    line.clear();
                }
                let _ = from.take(body as u64).read_to_end(&mut Vec::new());
                let _ = socket.write_all(said.as_bytes());
            }
        });
        Listener { address, came }
    }

    /// One that sends whoever asks to `other`.
    fn sending_to(other: &Listener) -> Listener {
        let to = format!("location: http://{}/\r\n", other.address);
        Listener::saying(format!("HTTP/1.1 302 Found\r\n{to}content-length: 0\r\nconnection: close\r\n\r\n"))
    }

    fn came(&self) -> usize {
        self.came.load(SeqCst)
    }
}

fn now() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).expect("clock").as_secs()
}

/// Whether a token of `idp`'s that says it is `iss`'s is taken, where `iss` is
/// configured as `tweak` leaves it.
fn taken(idp: &MockIssuer, iss: &str, tweak: impl FnOnce(&mut IssuerSettings)) -> bool {
    let mut settings = IssuerSettings::zitadel(iss.to_string(), vec![AUD.to_string()]);
    tweak(&mut settings);
    let orgs = Arc::new(|_: &str, org: &str| (org == ORG).then_some(Realm(7)));
    let a = OidcAuthenticator::new(vec![settings], &Trust::default(), orgs).expect("configured");
    let t = now();
    let token = idp.token(&json!({
        "iss": iss,
        "sub": "somebody",
        "aud": [AUD],
        "iat": t,
        "nbf": t,
        "exp": t + 600,
        "urn:zitadel:iam:user:resourceowner:id": ORG,
        format!("urn:zitadel:iam:org:project:{AUD}:roles"): { "reader": { ORG: "org.example" } },
    }));
    a.authenticate(&Credentials::Bearer { token: &token }, t * 1000).is_ok()
}

fn asks_whether_active(endpoint: String) -> Option<Introspection> {
    Some(Introspection {
        endpoint,
        client_id: "engram".into(),
        client_secret: Zeroizing::new("secret".into()),
        cache: Duration::from_millis(200),
    })
}

#[test]
fn no_redirect_of_a_provider_is_followed() {
    let idp = MockIssuer::start();
    let itself = idp.issuer();
    let active = "{\"active\": true}";
    let other = Listener::saying(format!(
        "HTTP/1.1 200 OK\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{active}",
        active.len()
    ));
    // THE CONTROL: asked by its own address, its word is taken.
    assert!(taken(&idp, &itself, |s| s.introspection = asks_whether_active(format!("http://{}/", other.address))));
    assert_eq!(other.came(), 1);

    let discovery = Listener::sending_to(&other);
    assert!(!taken(&idp, &format!("http://{}", discovery.address), |_| ()), "discovery");
    let keys = Listener::sending_to(&other);
    assert!(!taken(&idp, &itself, |s| s.jwks_uri = Some(format!("http://{}/keys", keys.address))), "keys");
    assert_eq!(other.came(), 1, "another address was asked for a provider's keys");
    let whether = Listener::sending_to(&other);
    let sent = taken(&idp, &itself, |s| s.introspection = asks_whether_active(format!("http://{}/", whether.address)));
    assert_eq!(other.came(), 1, "another address was asked whether a token is active");
    assert!(!sent, "an introspection that was sent elsewhere said yes");
    for (what, listener) in [("discovery", discovery), ("keys", keys), ("introspection", whether)] {
        assert!(listener.came() > 0, "THE CONTROL: nobody asked the one that redirects: {what}");
    }
}

#[test]
fn an_address_that_seems_to_name_this_machine_is_refused() {
    let own = "http://127.0.0.1:9";
    for bad in ["http://localhost:hunter2@host.example", "http://[::1]@host.example", "https://hunter2@host.example"] {
        let configured = |tweak: &dyn Fn(&mut IssuerSettings), iss: &str| {
            let mut s = IssuerSettings::zitadel(iss.to_string(), vec![AUD.to_string()]);
            tweak(&mut s);
            OidcAuthenticator::new(vec![s], &Trust::default(), Arc::new(|_: &str, _: &str| None)).err()
        };
        for e in [
            configured(&|_| (), bad),
            configured(&|s| s.jwks_uri = Some(bad.to_string()), own),
            configured(&|s| s.introspection = asks_whether_active(bad.to_string()), own),
        ] {
            let e = e.unwrap_or_else(|| panic!("{bad} was taken"));
            assert!(e.contains("a user or a password") && !e.contains("hunter2"), "{e}");
        }
    }
}

const AGAIN: &str = "RUN_AGAIN_BEHIND_A_PROXY";

#[test]
fn a_provider_on_this_machine_is_asked_by_no_proxy() {
    if std::env::var_os(AGAIN).is_some() {
        let told = ureq::Agent::config_builder().build();
        assert!(told.proxy().is_some(), "THE CONTROL: the client takes no proxy from the environment");
        let idp = MockIssuer::start();
        let iss = idp.issuer();
        let asks = asks_whether_active(format!("{iss}/introspect"));
        assert!(taken(&idp, &iss, |s| s.introspection = asks), "a provider on this machine did not answer");
        return;
    }
    let proxy = Listener::saying("HTTP/1.1 502 Bad\r\ncontent-length: 0\r\nconnection: close\r\n\r\n".into());
    let ran = Command::new(std::env::current_exe().expect("this test's binary"))
        .args(["--exact", "a_provider_on_this_machine_is_asked_by_no_proxy", "--nocapture"])
        .env(AGAIN, "1")
        .env("ALL_PROXY", format!("http://{}", proxy.address))
        .env_remove("NO_PROXY")
        .env_remove("no_proxy")
        .output()
        .expect("it runs again");
    assert_eq!(proxy.came(), 0, "the provider was asked by the proxy");
    let said = String::from_utf8_lossy(&ran.stdout).into_owned() + &String::from_utf8_lossy(&ran.stderr);
    assert!(ran.status.success() && said.contains("1 passed"), "{said}");
}
