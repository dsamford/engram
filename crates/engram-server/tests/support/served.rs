//! A server a test starts, served on loopback and stopped when the test is
//! done with it (ledger L-1730, the class L-1624 found).
//!
//! A server started with `run_server_with_config` serves until its process
//! ends. The counters the tests read — fsyncs, maintenance passes,
//! compactions asked for, the audit trail's records and the repetitions it
//! counted — are the process's, so a server an earlier test of the same
//! binary left running counted what it went on doing into every later
//! test's window: one counted 47 or 48 compactions into the next test's,
//! its directory removed under it. A [`Served`] is booted through a
//! [`Host`] and stopped when it is dropped, at the end of the test that
//! holds it, and the counts its own host keeps
//! ([`Host::maintenance_passes`] among them) are that test's alone.
//!
//! It is started by a function of this module, [`serve_until_dropped`],
//! which serves the configuration its caller hands it: the hygiene gate's
//! rule that tests reach a server over TLS follows a shared module's
//! functions to their callers, and holds each caller's configuration to the
//! harness's `[tls]` as it held `run_server_with_config`'s.

#![allow(dead_code)]

use std::net::{SocketAddr, TcpListener};
use std::time::Duration;

use engram_key::{Namespace, Realm};
use engram_server::ServerConfig;
use engram_server::host::{Host, HostOptions, ServerHandle};
use engram_store::Store;

/// A database booted under a test's configuration and served on a loopback
/// port of its own, until it is dropped.
pub struct Served {
    pub host: Host,
    pub handle: ServerHandle,
    pub addr: SocketAddr,
}

/// Boot the store `make_store` opens, under `cfg`, and serve it on a
/// loopback port of its own until the [`Served`] is dropped, as
/// `run_server_with_config` serves: the bind is known to the boot, and
/// checked against the security configuration. Its readers look for a stop
/// every 25 ms, so the drop does not wait on a quiet client.
pub fn serve_until_dropped(
    make_store: impl FnOnce() -> (Store, Realm, Namespace) + Send + 'static,
    cfg: ServerConfig,
) -> Served {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
    let addr = listener.local_addr().expect("addr");
    let host = Host::start(
        make_store,
        cfg,
        HostOptions {
            serve_on: Some(addr),
            stop_poll: Duration::from_millis(25),
            ..HostOptions::default()
        },
    )
    .expect("the server boots");
    let handle = host.serve(listener).expect("serve on loopback");
    Served { host, handle, addr }
}

impl Served {
    /// The port it is served on.
    pub fn port(&self) -> u16 {
        self.addr.port()
    }
}

impl Drop for Served {
    fn drop(&mut self) {
        self.handle.shutdown(Duration::from_secs(10));
        let report = self.host.shutdown(Duration::from_secs(10));
        if !std::thread::panicking() {
            assert!(report.still_running.is_empty(), "a test's server did not stop: {report:?}");
        }
    }
}
