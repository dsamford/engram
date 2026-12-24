#![allow(clippy::disallowed_methods)]
//! The byte-scanning canary (security milestone §6.4), against a serving
//! server: high-entropy markers written as node properties — one under a
//! declared range index, one under a full-text index, one read through the
//! trigram path — then sealed, spilled, compacted, checkpointed, rotated and
//! left quiet long enough for the maintenance thread to persist its index
//! sidecars. Then EVERY byte of EVERY file in the data directory is scanned.
//!
//! The control arm runs the same workload with encryption at rest off and
//! must find the markers — in a segment and in an index sidecar — or the scan
//! is proving nothing. The sealed arm must find none.

use std::net::TcpListener;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};

use engram_key::{Namespace, Realm};
use engram_server::ServerConfig;
use engram_server::config::SecurityConfig;
use engram_store::Store;
use engram_test_tls::{Client, pki};

fn marker(arm: &str, kind: &str, i: u32) -> String {
    let h = blake3::hash(format!("{arm}/{kind}/{i}").as_bytes()).to_hex();
    format!("MKR{}", &h[..29])
}

fn files(dir: &Path, out: &mut Vec<PathBuf>) {
    for e in std::fs::read_dir(dir).expect("read dir").flatten() {
        let p = e.path();
        if p.is_dir() {
            files(&p, out);
        } else {
            out.push(p);
        }
    }
}

/// `(file name, which marker kind)` for every file holding any marker, whole
/// or its first 16 bytes.
fn scan(dir: &Path, markers: &[(String, &'static str)]) -> Vec<(String, &'static str)> {
    let mut all = Vec::new();
    files(dir, &mut all);
    let mut hits = Vec::new();
    for p in all {
        // A file removed between the listing and the read (a compaction's
        // input, a renamed temporary) was superseded; skip it.
        let Ok(bytes) = std::fs::read(&p) else { continue };
        for (m, kind) in markers {
            let prefix = &m.as_bytes()[..16];
            if bytes.windows(prefix.len()).any(|w| w == prefix) {
                hits.push((p.file_name().unwrap().to_string_lossy().into_owned(), *kind));
            }
        }
    }
    hits.sort();
    hits.dedup();
    hits
}

/// A session over TLS, the server's certificate verified.
fn connect(addr: &str) -> Client {
    for _ in 0..200 {
        if let Ok(c) = engram_test_tls::connect(addr) {
            return c;
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    panic!("the server never became reachable");
}

fn wait_for(what: &str, within: Duration, mut done: impl FnMut() -> bool) {
    let deadline = Instant::now() + within;
    while !done() {
        assert!(Instant::now() < deadline, "{what} did not happen within {within:?}");
        std::thread::sleep(Duration::from_millis(100));
    }
}

fn has_file(dir: &Path, pred: impl Fn(&str) -> bool) -> bool {
    std::fs::read_dir(dir).is_ok_and(|rd| {
        rd.flatten()
            .any(|e| e.file_name().to_str().is_some_and(&pred))
    })
}

/// What an arm leaves behind: its directory, the markers it wrote, and its
/// keys when it sealed.
type Arm = (PathBuf, Vec<(String, &'static str)>, Option<Arc<engram_store::AtRest>>);

/// Serve `dir` with encryption at rest `on` or off, over the harness's TLS,
/// run the workload, and return the markers written. The harness's
/// certificate and key are beside the test binary, outside `dir`.
fn arm(
    root: &Path,
    name: &'static str,
    on: bool,
) -> Arm {
    let dir = root.join(name);
    std::fs::create_dir_all(&dir).expect("dir");
    let sec = SecurityConfig::parse(&format!(
        "{}\n[encryption]\nat_rest = {on}\n",
        pki().unauthenticated_config()
    ))
    .expect("parses");
    let decision = engram_server::at_rest::prepare(&sec, &dir).expect("prepare");
    assert_eq!(decision.at_rest.is_some(), on);
    let at_rest = decision.at_rest.clone();
    let (store, cache) =
        Store::open_paged_dir_with_wal_with(&dir, 4 << 20, &dir.join("engram.wal"), at_rest.clone())
            .expect("open");
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
    let addr = listener.local_addr().expect("addr").to_string();
    let cfg = ServerConfig {
        workers: 1,
        seal_after_versions: 64,
        compact_after_segments: 2,
        paged_dir: Some(dir.clone()),
        paged_spill_cache: Some(cache),
        maintenance_tick: Duration::from_millis(150),
        security: Some(Arc::new(sec)),
        ..ServerConfig::default()
    };
    std::thread::spawn(move || {
        let _ = engram_server::run_server_with_config(listener, move || (store, Realm(1), Namespace(1)), cfg);
    });
    let mut c = connect(&addr);
    c.run("CREATE INDEX person_email FOR (n:Person) ON (n.email)").expect("range index");
    c.run("CREATE FULLTEXT INDEX person_bio FOR (n:Person) ON EACH [n.bio]").expect("fulltext index");
    let mut markers = Vec::new();
    for i in 0..240u32 {
        let (e, b, n) = (marker(name, "email", i), marker(name, "bio", i), marker(name, "note", i));
        c.run(&format!("CREATE (:Person {{email: '{e}', bio: 'about {b} here', note: '{n}'}})"))
            .expect("create");
        markers.push((e, "range-indexed property"));
        markers.push((b, "full-text-indexed property"));
        markers.push((n, "plain property"));
        if i == 120 {
            if let Some(ar) = at_rest.as_ref() {
                ar.rotate(Realm(1)).expect("rotate the tenant key mid-load");
            }
        }
    }
    // SCHEMA NAMES — a label, a property and an index named for them. On a
    // store that seals at rest a new graph keys its dictionary by a keyed
    // hash and seals the names as values, so none of them reaches a file.
    let label = format!("Mkrlabel{}", &marker(name, "label", 0)[3..19]);
    let prop = format!("mkrprop{}", &marker(name, "prop", 0)[3..19]);
    let index = format!("mkrindex{}", &marker(name, "index", 0)[3..19]);
    c.run(&format!("CREATE INDEX {index} FOR (n:{label}) ON (n.{prop})")).expect("named index");
    for i in 0..30 {
        c.run(&format!("CREATE (:{label} {{{prop}: {i}}})")).expect("create");
    }
    assert_eq!(c.run(&format!("MATCH (n:{label}) WHERE n.{prop} >= 10 RETURN n")).expect("read"), 20);
    for (n, kind) in [(label, "label name"), (prop, "property name"), (index, "index name")] {
        markers.push((n, kind));
    }
    // Reads that build every derived structure: the range index, the
    // full-text index, and the trigram path behind CONTAINS.
    let probe = marker(name, "email", 7);
    assert_eq!(c.run(&format!("MATCH (n:Person) WHERE n.email = '{probe}' RETURN n.note")).expect("seek"), 1);
    assert_eq!(c.run("MATCH (n:Person) WHERE n.email > 'MKR' RETURN n.email").expect("range"), 240);
    let frag = &marker(name, "note", 11)[3..14];
    assert!(c.run(&format!("MATCH (n:Person) WHERE n.note CONTAINS '{frag}' RETURN n")).expect("contains") >= 1);
    c.run("CALL db.index.fulltext.queryNodes('person_bio', 'about') YIELD node RETURN node")
        .expect("fulltext");
    // Quiet: the maintenance thread seals and spills the tail, compacts, and
    // — on a quiescent tick — persists the declared range index beside the
    // segments.
    wait_for("a spill", Duration::from_secs(30), || has_file(&dir, |n| n.ends_with(".seg")));
    wait_for("an index sidecar", Duration::from_secs(30), || {
        has_file(&dir, |n| n.starts_with("idx-") && n.ends_with(".idx"))
    });
    std::thread::sleep(Duration::from_millis(600));
    (dir, markers, at_rest)
}

#[test]
fn no_sealed_realm_leaves_a_plaintext_marker_on_disk() {
    let root = std::env::temp_dir().join(format!("engram-byte-canary-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    std::fs::create_dir_all(&root).expect("root");

    let (control_dir, control_markers, _) = arm(&root, "control", false);
    let found = scan(&control_dir, &control_markers);
    assert!(
        found.iter().any(|(f, _)| f.ends_with(".seg")) && found.iter().any(|(f, _)| f.starts_with("idx-")),
        "the control was not found in a segment AND an index sidecar, so this gate proves \
         nothing: {found:?}"
    );
    for kind in ["label name", "property name", "index name"] {
        assert!(
            found.iter().any(|(_, k)| *k == kind),
            "the control's {kind} was found nowhere, so the sealed arm's absence proves nothing: {found:?}"
        );
    }

    let (sealed_dir, sealed_markers, at_rest) = arm(&root, "sealed", true);
    let found = scan(&sealed_dir, &sealed_markers);
    assert!(found.is_empty(), "plaintext values on disk under encryption at rest: {found:?}");

    // The sealed sidecar is ADOPTED by a store opened with the keys — sealing
    // it must not quietly turn every restart into a rebuild — and a sidecar
    // renamed to another coordinate is refused rather than served there.
    let copy = root.join("copy");
    std::fs::create_dir_all(&copy).expect("copy dir");
    let mut sidecar = None;
    for e in std::fs::read_dir(&sealed_dir).expect("read").flatten() {
        let n = e.file_name().to_string_lossy().into_owned();
        if n.ends_with(".seg") || n.ends_with(".idx") {
            std::fs::copy(e.path(), copy.join(&n)).expect("copy");
            if n.starts_with("idx-") {
                sidecar = Some(n);
            }
        }
    }
    let sidecar = sidecar.expect("a sidecar was copied");
    // `idx-<coordinate>-<property>-<label>.idx`: a declared label's index over
    // its property, the tokens of each (ledger L-1958).
    let (token, label): (u32, u32) = {
        let mut tokens = sidecar
            .trim_end_matches(".idx")
            .rsplit('-')
            .map(|t| t.parse::<u32>().expect("a token in the sidecar's name"));
        let label = tokens.next().expect("its label");
        (tokens.next().expect("its property"), label)
    };
    // Each look under graph 1/1's own key view: the keys are the served
    // store's, whose boot completed, so they open nothing for work with no
    // view.
    let in_graph = |f: &dyn Fn() -> bool| engram_store::with_key_view(engram_store::MaintenanceView::graph(Realm(1), Namespace(1)), f);
    let (reopened, _) = Store::open_paged_dir_with(&copy, 4 << 20, at_rest.clone()).expect("reopen");
    assert!(
        in_graph(&|| reopened.persisted_scoped_index_with_set(Realm(1), Namespace(1), label, token).is_some()),
        "a sealed sidecar was not adopted by a store holding its keys"
    );
    drop(reopened);
    let moved = sidecar.replace(&format!("-{token}-{label}.idx"), &format!("-{}-{label}.idx", token + 1));
    std::fs::rename(copy.join(&sidecar), copy.join(&moved)).expect("rename");
    let (reopened, _) = Store::open_paged_dir_with(&copy, 4 << 20, at_rest).expect("reopen");
    assert!(
        in_graph(&|| reopened.persisted_scoped_index_with_set(Realm(1), Namespace(1), label, token + 1).is_none()),
        "a sealed sidecar renamed to another property was served under that name"
    );
    // The keys were generated beside the data directory, never inside it.
    assert!(root.join("sealed.keys").join("keystore").exists());
    assert!(!sealed_dir.join("keystore").exists());
    let _ = std::fs::remove_dir_all(&root);
}
