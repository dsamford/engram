#![allow(clippy::disallowed_methods)]
//! `--keep-full-log` and `--cdc-retain N` on a `--paged-dir` server. A paged
//! server checkpoints its write-ahead log behind each spill: the file is
//! rotated to hold only what the spilled segments do not, and the commit log
//! in memory — which the change feed reads — was cut at the same point,
//! whatever the flags asked. So a change-feed consumer could read no further
//! back than the last spill, though `--keep-full-log`'s own startup line said
//! the whole log was kept. The file is rotated as before; the log in memory
//! keeps the window the flags ask for: all of it, or the last `N` entries.
//! A restart keeps what the log file holds, from the last spill on.

use std::collections::BTreeMap;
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
        let root = std::env::temp_dir().join(format!("engram-paged-cdc-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(root.join("data")).expect("dir");
        Scratch(root)
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// A paged server over `data`, with `flags`, and what it says on stderr.
struct Server {
    child: Child,
    _lines: Receiver<String>,
    addr: SocketAddr,
}

impl Server {
    fn start(root: &Path, flags: &[&str]) -> Server {
        let config = root.join("engram.toml");
        std::fs::write(&config, pki().unauthenticated_config()).expect("write the configuration");
        let mut child = Command::new(env!("CARGO_BIN_EXE_engram-server"))
            .arg("127.0.0.1:0")
            .arg("--paged-dir")
            .arg(root.join("data"))
            .arg("--config")
            .arg(&config)
            .args(flags)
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
        let deadline = Instant::now() + Duration::from_secs(90);
        let mut said = Vec::new();
        loop {
            match lines.recv_timeout(deadline.saturating_duration_since(Instant::now())) {
                Ok(l) => {
                    if let Some(a) = l.split("listening on bolt+s://").nth(1) {
                        let addr = a.trim().parse().expect("the listening address");
                        return Server { child, _lines: lines, addr };
                    }
                    said.push(l);
                }
                Err(_) => {
                    let _ = child.kill();
                    let _ = child.wait();
                    panic!("the server never listened:\n{}", said.join("\n"));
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

fn position(c: &mut engram_test_tls::Client) -> Value {
    let rows = c.query("CALL db.cdc.current() YIELD id RETURN id").expect("current");
    match rows.as_slice() {
        [Value::List(row)] => row[0].clone(),
        [v] => v.clone(),
        other => panic!("a position: {other:?}"),
    }
}

/// The changes the feed answers after `from`, or its refusal.
fn feed(c: &mut engram_test_tls::Client, from: &Value) -> Result<usize, String> {
    let params: BTreeMap<String, Value> = [("from".to_string(), from.clone())].into_iter().collect();
    c.query_with("CALL db.cdc.query($from) YIELD id RETURN id", params)
        .map(|rows| rows.len())
        .map_err(|e| e.to_string())
}

#[test]
fn a_paged_servers_change_feed_keeps_its_window_across_a_spill() {
    for flags in [&["--keep-full-log"][..], &["--cdc-retain", "100000"][..]] {
        let d = Scratch::new(&flags[0].replace('-', ""));
        let srv = Server::start(&d.0, flags);
        let mut c = engram_test_tls::connect(srv.addr).expect("connect");
        // A position after a change of the graph's own, which the log holds.
        c.run("CREATE (:Item {i: -1})").expect("a write");
        let from = position(&mut c);
        for i in 0..10 {
            c.run(&format!("CREATE (:Item {{i: {i}}})")).expect("a write");
        }
        assert_eq!(feed(&mut c, &from), Ok(10), "{flags:?}: before the spill");
        // Seal, spill and checkpoint the log behind the segments, as the
        // maintenance pass does when the tail is large enough.
        c.run("CALL engram.checkpoint()").expect("the checkpoint");
        assert_eq!(feed(&mut c, &from), Ok(10), "{flags:?}: the window across the spill");
        drop(c);
    }
    // The control: with neither flag the window is the last spill's.
    let d = Scratch::new("none");
    let srv = Server::start(&d.0, &[]);
    let mut c = engram_test_tls::connect(srv.addr).expect("connect");
    c.run("CREATE (:Item {i: -1})").expect("a write");
    let from = position(&mut c);
    for i in 0..10 {
        c.run(&format!("CREATE (:Item {{i: {i}}})")).expect("a write");
    }
    assert_eq!(feed(&mut c, &from), Ok(10), "before the spill");
    c.run("CALL engram.checkpoint()").expect("the checkpoint");
    let e = feed(&mut c, &from).expect_err("a position before the spill, kept by no flag");
    assert!(e.contains("before the earliest change still held"), "{e}");
}
