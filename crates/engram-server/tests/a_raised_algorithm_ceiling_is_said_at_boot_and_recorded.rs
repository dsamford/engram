#![allow(clippy::disallowed_methods)]
//! A graph-algorithm ceiling raised above its built-in default is a weakened
//! default: said at boot, and on the boot's audit configuration record, with
//! the variable that raised it.
//!
//! The five ceilings (`algo_node_ceiling` and the four after it) bound what
//! one algorithm statement may take of the process's memory and CPU, as the
//! row budget bounds what one statement may materialise, and an unlimited row
//! budget is a weakened default. On the server binary the `ENGRAM_ALGO_*`
//! variables win over the settings, and the environment is in no
//! configuration's digest: a ceiling raised to no bound by one of them left
//! no line at boot and nothing on the record.

use std::io::{BufRead, BufReader};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::mpsc::channel;
use std::time::{Duration, Instant};

use engram_test_tls::pki;

struct Root(PathBuf);

impl Root {
    fn new(tag: &str) -> Root {
        let r = std::env::temp_dir().join(format!("engram-algo-weak-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&r);
        for d in ["conf", "audit", "beacons", "export"] {
            std::fs::create_dir_all(r.join(d)).expect("dir");
        }
        Root(r)
    }
    fn p(&self, rel: &str) -> PathBuf {
        self.0.join(rel)
    }
}

impl Drop for Root {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn lit(p: &Path) -> String {
    format!("'{}'", p.display())
}

#[test]
fn a_ceiling_raised_by_its_variable_is_said_at_boot_and_recorded() {
    let r = Root::new("variable");
    // The server serves TLS, as a deployment does.
    std::fs::write(
        r.p("conf/engram.toml"),
        format!(
            "[auth]\nmode = \"off\"\n\n[keys]\nkeystore = {}\nunlock_file = {}\nallow_colocated_unlock = true\n\n\
             [audit]\ndir = {}\nbeacons = {}\n[[audit.export]]\nkind = \"jsonl\"\npath = {}\n\n{}",
            lit(&r.p("conf/keystore")),
            lit(&r.p("conf/unlock")),
            lit(&r.p("audit")),
            lit(&r.p("beacons/beacons")),
            lit(&r.p("export/audit.jsonl")),
            pki().tls_section(),
        ),
    )
    .expect("write the configuration");
    let mut child = Command::new(env!("CARGO_BIN_EXE_engram-server"))
        .arg("127.0.0.1:0")
        .arg("--config")
        .arg(r.p("conf/engram.toml"))
        .arg("--data-dir")
        .arg(r.p("data"))
        .env("ENGRAM_ALGO_WORK_CEILING", u64::MAX.to_string())
        // At its default: not a weakening.
        .env("ENGRAM_ALGO_NODE_CEILING", engram_graph::algo::NODE_CEILING.to_string())
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn the server");
    let stderr = child.stderr.take().expect("stderr");
    let (tx, said) = channel();
    std::thread::spawn(move || {
        for line in BufReader::new(stderr).lines().map_while(Result::ok) {
            if tx.send(line).is_err() {
                break;
            }
        }
    });
    // Until the audit trail holds the boot's configuration record.
    let deadline = Instant::now() + Duration::from_secs(90);
    let record = loop {
        let trail = std::fs::read_to_string(r.p("export/audit.jsonl")).unwrap_or_default();
        if let Some(line) = trail.lines().find(|l| l.contains("\"event\":\"config\"")) {
            break line.to_string();
        }
        if let Some(status) = child.try_wait().expect("try_wait") {
            let lines: Vec<String> = said.try_iter().collect();
            panic!("the server exited ({status}) before it served:\n{}", lines.join("\n"));
        }
        assert!(Instant::now() < deadline, "the server never wrote its configuration record");
        std::thread::sleep(Duration::from_millis(50));
    };
    let _ = child.kill();
    let _ = child.wait();
    // Everything it said: the pipe closes with the process.
    let lines: Vec<String> = said.iter().collect();
    let transcript = lines.join("\n");
    assert!(
        lines
            .iter()
            .any(|l| l.contains("WEAKENED DEFAULT") && l.contains("algo_work_ceiling") && l.contains("ENGRAM_ALGO_WORK_CEILING")),
        "the boot did not say the raised ceiling, and the variable that raised it:\n{transcript}"
    );
    assert!(
        record.contains("algo_work_ceiling") && record.contains("ENGRAM_ALGO_WORK_CEILING"),
        "the configuration record does not carry the raised ceiling: {record}"
    );
    assert!(
        !lines.iter().any(|l| l.contains("algo_node_ceiling")) && !record.contains("algo_node_ceiling"),
        "a ceiling at its default was reported weakened:\n{transcript}\n{record}"
    );
}
