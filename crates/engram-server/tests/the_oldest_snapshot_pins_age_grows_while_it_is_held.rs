//! How long ago the store's clock passed its oldest pinned point
//! (`engram_server_oldest_snapshot_pin_age_ms`): 0 while nothing is pinned,
//! growing while a pin the clock has passed is held, and 0 again once it is
//! let go.
//!
//! The statement watchdog notes the clock and the oldest pin once a second,
//! so the age is read to the second. The gauge is the process's, so this
//! file serves one server and holds one test.

#![allow(clippy::disallowed_methods, clippy::disallowed_types)]

use std::net::TcpListener;
use std::sync::Arc;
use std::time::{Duration, Instant};

use engram_key::{Namespace, Realm};
use engram_server::ServerConfig;
use engram_server::config::SecurityConfig;
use engram_server::host::{Host, HostOptions, ServerHandle};
use engram_store::Store;
use engram_test_tls::{Client, pki};

const AGE: &str = "engram_server_oldest_snapshot_pin_age_ms";

/// A server over `store`, stopped when it is dropped: authentication off and
/// the harness's TLS, as a deployment's.
struct Served {
    host: Host,
    handle: ServerHandle,
    port: u16,
}

impl Served {
    fn over(store: Store) -> Served {
        let sec = SecurityConfig::parse(&pki().unauthenticated_config()).expect("the test configuration parses");
        let cfg = ServerConfig {
            security: Some(Arc::new(sec)),
            ..ServerConfig::default()
        };
        let host = Host::start(
            move || (store, Realm(1), Namespace(1)),
            cfg,
            HostOptions {
                stop_poll: Duration::from_millis(25),
                ..HostOptions::default()
            },
        )
        .expect("the server boots");
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
        let port = listener.local_addr().expect("addr").port();
        let handle = host.serve(listener).expect("serve");
        Served { host, handle, port }
    }

    fn connect(&self) -> Client {
        engram_test_tls::connect(format!("127.0.0.1:{}", self.port)).expect("connect")
    }
}

impl Drop for Served {
    fn drop(&mut self) {
        self.handle.shutdown(Duration::from_secs(10));
        let _ = self.host.shutdown(Duration::from_secs(10));
    }
}

/// The age as the metrics read it now.
fn age() -> u64 {
    engram_server::metrics::render(None)
        .lines()
        .find_map(|l| l.strip_prefix(AGE)?.strip_prefix(' ')?.trim().parse().ok())
        .unwrap_or_else(|| panic!("no metric {AGE}"))
}

/// The age once it is what `wanted` says, within 30 s; what it last read
/// otherwise, in the panic.
fn age_once(wanted: impl Fn(u64) -> bool, what: &str) -> u64 {
    let deadline = Instant::now() + Duration::from_secs(30);
    loop {
        let now = age();
        if wanted(now) {
            return now;
        }
        assert!(Instant::now() < deadline, "the oldest pin's age did not read {what} within 30 s: it read {now} ms");
        std::thread::sleep(Duration::from_millis(50));
    }
}

#[test]
fn the_oldest_pins_age_grows_while_it_is_held_and_is_0_once_it_goes() {
    let store = Store::new();
    let server = Served::over(store.clone());
    let mut c = server.connect();
    c.run("CREATE (:P {i: 0})").expect("a write");
    // Two notes after the write, with nothing pinned: 0.
    std::thread::sleep(Duration::from_millis(2_500));
    assert_eq!(age(), 0, "nothing is pinned");

    let pin = store.pin_snapshot();
    // The clock passes the pinned point.
    c.run("CREATE (:P {i: 1})").expect("a write");
    let first = age_once(|a| a >= 1_000, "a second or more while the pin is held");
    std::thread::sleep(Duration::from_millis(2_500));
    let later = age();
    assert!(later >= first + 1_000, "held 2.5 s more, the pin's age went from {first} ms to {later} ms");

    drop(pin);
    age_once(|a| a == 0, "0 once the pin is let go");
    drop(c);
}
