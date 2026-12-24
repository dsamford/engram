#![allow(clippy::disallowed_methods)]
//! The server binary says `listening on` once its boot is done, and a boot
//! that is refused never says it (ledger L-1631).
//!
//! Scripts, the benchmark harness and this suite's own tests wait for the
//! line and take the server to be ready when it comes. It was said right
//! after the bind, before the keystore, the audit trail, the store and the
//! TLS configuration were set up: connections made on the line queued in
//! the listener's backlog until the boot finished, and a boot refused after
//! the bind (a directory encrypted at rest served with encryption at rest
//! off, say) had already said it was listening. Here the shipped binary is
//! booted over a data directory, and every line its boot says (its
//! configuration, its log, its weakened defaults, its warm-up) must come
//! before `listening on`, and a client must be answered on the line; then a
//! boot over the same directory that is refused after its bind must exit
//! without saying it.

use std::io::{BufRead, BufReader};
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::mpsc::{Receiver, channel};
use std::time::{Duration, Instant};

use engram_cypher::Value;
use engram_test_tls::pki;

struct Scratch(PathBuf);

impl Scratch {
    fn new(tag: &str) -> Scratch {
        let root = std::env::temp_dir().join(format!("engram-listening-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(root.join("conf")).expect("dir");
        Scratch(root)
    }
    fn p(&self, rel: &str) -> PathBuf {
        self.0.join(rel)
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// The shipped binary over `data`, with the configuration file `config`,
/// its standard error read line by line. Killed on drop.
struct Server {
    child: Child,
    lines: Receiver<String>,
}

impl Server {
    fn start(data: &Path, config: &Path) -> Server {
        let mut child = Command::new(env!("CARGO_BIN_EXE_engram-server"))
            .arg("127.0.0.1:0")
            .arg("--data-dir")
            .arg(data)
            .arg("--config")
            .arg(config)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn the server");
        let (tx, lines) = channel();
        let err = child.stderr.take().expect("stderr");
        std::thread::spawn(move || {
            for l in BufReader::new(err).lines().map_while(Result::ok) {
                if tx.send(l).is_err() {
                    break;
                }
            }
        });
        Server { child, lines }
    }

    /// Every line said up to and including `listening on`, and the address
    /// it names; or, when the process ends first, every line it said.
    fn until_listening(&mut self) -> (Vec<String>, Option<SocketAddr>) {
        let mut said = Vec::new();
        let deadline = Instant::now() + Duration::from_secs(90);
        loop {
            match self.lines.recv_timeout(deadline.saturating_duration_since(Instant::now())) {
                Ok(l) => {
                    let at = l.contains("listening on").then(|| l.rsplit("://").next().and_then(|a| a.trim().parse().ok()));
                    said.push(l);
                    if let Some(addr) = at {
                        return (said, Some(addr.expect("`listening on` names an address")));
                    }
                }
                // The process ended, its standard error with it.
                Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => return (said, None),
                Err(std::sync::mpsc::RecvTimeoutError::Timeout) => {
                    let _ = self.child.kill();
                    panic!("the server neither listened nor ended within 90 s:\n{}", said.join("\n"));
                }
            }
        }
    }
}

impl Drop for Server {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

/// What a boot over a fresh data directory says before it is ready, each
/// said by a different part of it: the configuration it read, the log it
/// replays, the weakened defaults its boot lists, and the warm-up of the
/// derived structures, the last thing the boot does before it accepts.
const SAID_BY_THE_BOOT: &[&str] = &["configuration:", "durable:", "WEAKENED DEFAULT:", "warmed in"];

#[test]
fn the_binary_says_it_is_listening_only_once_its_boot_is_done() {
    let d = Scratch::new("boot");
    let config = d.p("conf/engram.toml");
    std::fs::write(&config, pki().unauthenticated_config()).expect("write the configuration");
    let mut server = Server::start(&d.p("data"), &config);
    let (said, addr) = server.until_listening();
    let addr = addr.unwrap_or_else(|| panic!("the server ended without listening:\n{}", said.join("\n")));
    for line in SAID_BY_THE_BOOT {
        assert!(
            said.iter().any(|l| l.contains(line)),
            "the server said `listening on` before its boot said `{line}`:\n{}",
            said.join("\n")
        );
    }
    // Ready on the line: the first client is answered, over TLS.
    let mut c = engram_test_tls::connect(addr).expect("connect on the line");
    assert_eq!(
        c.query("RETURN 1 AS n").expect("answered on the line"),
        vec![Value::List(vec![Value::Int(1)].into())]
    );
    drop(c);
    drop(server);

    // The directory is encrypted at rest now. Served with encryption at
    // rest off, it is refused once the listener is bound, before anything
    // is served: the boot says why and exits, and never says it listens.
    let plaintext = d.p("conf/plaintext.toml");
    std::fs::write(&plaintext, format!("{}\n[encryption]\nat_rest = false\n", pki().unauthenticated_config()))
        .expect("write the configuration");
    let mut refused = Server::start(&d.p("data"), &plaintext);
    let (said, addr) = refused.until_listening();
    let status = refused.child.wait().expect("the refused server's exit");
    assert!(
        addr.is_none(),
        "a boot refused after its bind said it was listening:\n{}",
        said.join("\n")
    );
    assert_eq!(status.code(), Some(2), "{}", said.join("\n"));
    assert!(
        said.iter().any(|l| l.contains("with encryption at rest off")),
        "the boot was refused, but not for serving an encrypted directory in plaintext:\n{}",
        said.join("\n")
    );
}
