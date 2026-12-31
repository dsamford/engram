#![allow(clippy::disallowed_methods)]
//! Encryption at rest is on by default for a fresh data directory, opt-in for
//! one that already holds plaintext, and one-way (security milestone §6.4,
//! decision 6): a directory that has been encrypted refuses to be served with
//! encryption off, because its sealed values would not open and its new ones
//! would be written in the clear beside them.

use std::path::{Path, PathBuf};
use std::sync::Arc;

use engram_key::{KeyPrefix, Kind, Namespace, Partition, Realm};
use engram_server::at_rest::{MARKER, prepare};
use engram_server::config::SecurityConfig;
use engram_store::{Store, StoredValue};

fn root(tag: &str) -> PathBuf {
    let r = std::env::temp_dir().join(format!("engram-oneway-{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&r);
    std::fs::create_dir_all(r.join("data")).expect("dir");
    r
}

fn sec(at_rest: &str) -> SecurityConfig {
    SecurityConfig::parse(&format!("[auth]\nmode = \"off\"\n{at_rest}")).expect("parses")
}

fn px() -> KeyPrefix {
    KeyPrefix {
        realm: Realm(1),
        namespace: Namespace(1),
        kind: Kind::NODE,
        partition: Partition(1),
    }
}

/// Write one plaintext record through a WAL-backed store, as a server
/// without encryption did.
fn plaintext_history(dir: &Path) {
    let s = Store::open_wal(&dir.join("engram.wal")).expect("open");
    s.put(&px(), b"old", StoredValue::Plain(b"from before".to_vec())).expect("put");
}

#[test]
fn a_fresh_directory_is_encrypted_by_default_with_keys_generated_beside_it() {
    let r = root("fresh");
    let d = prepare(&sec(""), &r.join("data")).expect("prepare");
    assert!(d.at_rest.is_some(), "a fresh data directory was not encrypted by default");
    assert!(r.join("data").join(MARKER).exists(), "no marker");
    assert!(r.join("data.keys/keystore").exists(), "the keystore is not beside the data directory");
    assert!(!r.join("data/keystore").exists(), "a keystore inside the data directory");
    // Said among the boot's weakened defaults, not as a plain notice.
    let weakened = engram_server::at_rest::weakened(&sec(""), &r.join("data"), None, None);
    assert!(
        weakened.iter().any(|n| n.starts_with("keys:") && n.contains("filesystem")),
        "generated keys beside the data are a weakened default and must say so: {weakened:?}"
    );
    assert!(!d.notices.iter().any(|n| n.starts_with("keys:")), "{:?}", d.notices);
    let _ = std::fs::remove_dir_all(&r);
}

#[test]
fn an_encrypted_directory_refuses_to_be_served_in_plaintext() {
    let r = root("refuse");
    prepare(&sec(""), &r.join("data")).expect("first boot, encrypted");
    let e = prepare(&sec("[encryption]\nat_rest = false\n"), &r.join("data"))
        .err()
        .expect("an encrypted directory was served in plaintext");
    assert!(e.contains("encryption at rest off"), "{e}");
    // Left to the default it stays encrypted, marker and all.
    assert!(prepare(&sec(""), &r.join("data")).expect("reboot").at_rest.is_some());
    let _ = std::fs::remove_dir_all(&r);
}

#[test]
fn a_plaintext_directory_keeps_working_until_it_opts_in_and_then_cannot_go_back() {
    let r = root("optin");
    plaintext_history(&r.join("data"));
    let d = prepare(&sec(""), &r.join("data")).expect("prepare");
    assert!(d.at_rest.is_none(), "an existing plaintext directory was encrypted without opting in");
    // Said once, as the weakened default it is, in the boot's one list
    // (`plaintext_weakened`, ledger L-788), not as a notice beside it.
    assert!(!d.notices.iter().any(|n| n.contains("plaintext")), "{:?}", d.notices);
    let said = engram_server::at_rest::plaintext_weakened(Some(&r.join("data")));
    assert!(
        said.contains(&r.join("data").display().to_string()) && said.contains("holds plaintext"),
        "{said}"
    );
    assert!(!r.join("data").join(MARKER).exists());
    // Opted in: the old record still reads, new ones are sealed. The open
    // adopts what the directory holds, and the marker is written after it
    // (remediation plan M20).
    let d = prepare(&sec("[encryption]\nat_rest = true\n"), &r.join("data")).expect("opt in");
    let ar = d.at_rest.expect("on");
    assert!(ar.opting_in(), "an opt-in adopts what the directory holds");
    assert!(!r.join("data").join(MARKER).exists(), "the marker waits for the adoption");
    let s = Store::open_wal_with(&r.join("data/engram.wal"), Some(Arc::clone(&ar))).expect("mixed corpus opens");
    engram_server::at_rest::complete_opt_in(&r.join("data"), &ar).expect("the opt-in completes");
    assert!(r.join("data").join(MARKER).exists());
    assert_eq!(s.get(&px(), b"old"), Some(b"from before".to_vec()));
    s.put(&px(), b"new", StoredValue::Plain(b"sealed now".to_vec())).expect("put");
    drop(s);
    // The boot that opted in is over, and its hold on the key table with it:
    // a key table is one process's at a time (remediation plan M19).
    drop(ar);
    // The next boot is a sealed one: the record from before the opt-in is
    // still served, adopted under the log's adoption beacon.
    let d = prepare(&sec("[encryption]\nat_rest = true\n"), &r.join("data")).expect("a sealed boot");
    let ar = d.at_rest.expect("on");
    assert!(!ar.opting_in(), "a marked directory adopts nothing");
    let s = Store::open_wal_with(&r.join("data/engram.wal"), Some(ar)).expect("the adopted corpus opens sealed");
    assert_eq!(s.get(&px(), b"old"), Some(b"from before".to_vec()));
    assert_eq!(s.get(&px(), b"new"), Some(b"sealed now".to_vec()));
    drop(s);
    let wal = std::fs::read(r.join("data/engram.wal")).expect("read");
    assert!(wal.windows(11).any(|w| w == b"from before"), "the old plaintext record is still the old record");
    assert!(!wal.windows(10).any(|w| w == b"sealed now"), "a write after opting in reached the WAL in plaintext");
    // And from here it is one-way.
    let said = prepare(&sec("[encryption]\nat_rest = false\n"), &r.join("data")).err().expect("it is one-way");
    assert!(said.contains("with encryption at rest off"), "refused for something else: {said}");
    let _ = std::fs::remove_dir_all(&r);
}

#[test]
fn the_binary_refuses_an_encrypted_directory_with_encryption_off() {
    let r = root("bin");
    prepare(&sec(""), &r.join("data")).expect("first boot, encrypted");
    let conf = r.join("off.toml");
    // Served over TLS, as a deployment is: what is refused is the data's
    // encryption, not the transport.
    std::fs::write(
        &conf,
        format!("[auth]\nmode = \"off\"\n[encryption]\nat_rest = false\n\n{}", engram_test_tls::pki().tls_section()),
    )
    .expect("write");
    let (code, said) = refused(&conf, &r.join("data"), "an encrypted directory was served with encryption off");
    assert_eq!(code, Some(2), "{said}");
    assert!(said.contains("encryption at rest off"), "refused, but not by name: {said}");
    let _ = std::fs::remove_dir_all(&r);
}

#[test]
fn scheduled_rotation_moves_a_tenant_to_a_new_generation_and_old_values_still_open() {
    let r = root("rotate");
    let ar = prepare(&sec(""), &r.join("data")).expect("prepare").at_rest.expect("on");
    let wal = r.join("data/engram.wal");
    let s = Store::open_wal_with(&wal, Some(std::sync::Arc::clone(&ar))).expect("open");
    s.put(&px(), b"before", StoredValue::Plain(b"generation one".to_vec())).expect("put");
    let first = ar.ring().current_epoch(Realm(1)).expect("epoch");
    engram_server::at_rest::spawn_rotation(
        std::sync::Arc::clone(&ar),
        1,
        std::time::Duration::from_millis(50),
        None,
    );
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
    while ar.ring().current_epoch(Realm(1)).expect("epoch") == first {
        assert!(std::time::Instant::now() < deadline, "no rotation within 10 s of its period");
        std::thread::sleep(std::time::Duration::from_millis(20));
    }
    s.put(&px(), b"after", StoredValue::Plain(b"generation two".to_vec())).expect("put");
    drop(s);
    let s = Store::open_wal_with(&wal, Some(ar)).expect("reopen across the rotation");
    assert_eq!(s.get(&px(), b"before"), Some(b"generation one".to_vec()));
    assert_eq!(s.get(&px(), b"after"), Some(b"generation two".to_vec()));
    let _ = std::fs::remove_dir_all(&r);
}

/// The marker is a file in the data directory, and a writer without the keys
/// can delete it. Without it the next boot took the directory for one that
/// was never encrypted: served it in plaintext with the setting left out or
/// off, and with `at_rest = true` opted it in again, adopting whatever that
/// writer had put in it (remediation plan L6). The key table records the
/// directory as encrypted too, beside the keys, so a marker gone from a
/// directory that holds data is refused by name under every setting. Put
/// back, the directory is served sealed again, and nothing in it is adopted.
/// A directory emptied of everything is fresh — nothing in it to adopt — and
/// is marked again; with encryption off it is refused, as a marked one is.
#[test]
fn a_deleted_at_rest_marker_is_detected() {
    let r = root("deleted-marker");
    let data = r.join("data");
    let ar = prepare(&sec(""), &data).expect("first boot, encrypted").at_rest.expect("on");
    let s = Store::open_wal_with(&data.join("engram.wal"), Some(Arc::clone(&ar))).expect("open");
    s.put(&px(), b"k", StoredValue::Plain(b"sealed at rest".to_vec())).expect("put");
    drop(s);
    drop(ar);
    let marker = std::fs::read(data.join(MARKER)).expect("the marker");

    std::fs::remove_file(data.join(MARKER)).expect("the marker deleted");
    for setting in ["", "[encryption]\nat_rest = true\n", "[encryption]\nat_rest = false\n"] {
        match prepare(&sec(setting), &data) {
            Ok(d) => panic!(
                "a directory whose marker was deleted was served under {setting:?}: encrypted {}, opting in {}",
                d.at_rest.is_some(),
                d.held_plaintext
            ),
            Err(e) => assert!(
                e.contains(MARKER) && e.contains("key table") && e.contains(&data.display().to_string()),
                "the refusal names the marker, the key table that records the directory, and the directory: {e}"
            ),
        }
    }
    assert!(!data.join(MARKER).exists(), "a refused boot wrote the marker back");

    std::fs::write(data.join(MARKER), &marker).expect("the marker put back");
    let d = prepare(&sec(""), &data).expect("served again with its marker");
    let ar = d.at_rest.expect("sealed");
    assert!(!ar.opting_in(), "a marked directory adopts nothing");
    let s = Store::open_wal_with(&data.join("engram.wal"), Some(Arc::clone(&ar))).expect("the sealed log");
    assert_eq!(s.get(&px(), b"k"), Some(b"sealed at rest".to_vec()));
    drop(s);
    drop(ar);

    // Emptied: nothing to adopt, so nothing to refuse — but the key table
    // records it encrypted, and an encrypted directory is served only
    // encrypted, so with encryption off it is refused as a marked one is.
    std::fs::remove_dir_all(&data).expect("emptied");
    std::fs::create_dir_all(&data).expect("dir");
    match prepare(&sec("[encryption]\nat_rest = false\n"), &data) {
        Ok(d) => panic!(
            "an emptied directory the key table records encrypted was served with encryption off: encrypted {}",
            d.at_rest.is_some()
        ),
        Err(e) => assert!(
            e.contains("key table") && e.contains(&data.display().to_string()),
            "the refusal names the key table that records the directory, and the directory: {e}"
        ),
    }
    assert!(!data.join(MARKER).exists(), "a refused boot marked the emptied directory");
    assert!(prepare(&sec(""), &data).expect("a fresh directory").at_rest.is_some());
    assert!(data.join(MARKER).exists(), "a fresh directory is marked again");
    let _ = std::fs::remove_dir_all(&r);
}

/// The key table records an encrypted directory by the path it was
/// encrypted at, so a directory moved to another path — its keys moved with
/// it — and stripped of its marker was not recognised by the record: the
/// next boot took it for one never encrypted, and served it in plaintext, or
/// with `at_rest = true` opted it in again, adopting whatever someone had put
/// in it. Its own files say what it is wherever it is: what a store sealed at
/// rest writes — here a write-ahead log with keyed beacons and values sealed
/// at rest — cannot be written without the keys, nor removed without what it
/// holds. Such a directory is refused by name under every setting. With its
/// marker put back it is served sealed at its new path, and nothing in it is
/// adopted.
#[test]
fn a_sealed_directory_moved_with_its_key_table_and_stripped_of_its_marker_is_refused_by_name() {
    let r = root("moved");
    let (data, moved) = (r.join("data"), r.join("moved"));
    let ar = prepare(&sec(""), &data).expect("first boot, encrypted").at_rest.expect("on");
    let s = Store::open_wal_with(&data.join("engram.wal"), Some(Arc::clone(&ar))).expect("open");
    s.put(&px(), b"k", StoredValue::Plain(b"sealed at rest".to_vec())).expect("put");
    drop(s);
    drop(ar);
    let marker = std::fs::read(data.join(MARKER)).expect("the marker");

    // Moved, with the keys generated beside it, and its marker deleted.
    std::fs::rename(&data, &moved).expect("the directory moved");
    std::fs::rename(r.join("data.keys"), r.join("moved.keys")).expect("its keys moved with it");
    std::fs::remove_file(moved.join(MARKER)).expect("the marker deleted");
    for setting in ["", "[encryption]\nat_rest = true\n", "[encryption]\nat_rest = false\n"] {
        match prepare(&sec(setting), &moved) {
            Ok(d) => panic!(
                "a sealed directory moved and stripped of its marker was served under {setting:?}: encrypted {}, opting in {}",
                d.at_rest.is_some(),
                d.held_plaintext
            ),
            Err(e) => assert!(
                e.contains(MARKER) && e.contains("encrypted at rest") && e.contains(&moved.display().to_string()),
                "the refusal names the marker, what the files show, and the directory: {e}"
            ),
        }
    }
    assert!(!moved.join(MARKER).exists(), "a refused boot wrote the marker back");

    std::fs::write(moved.join(MARKER), &marker).expect("the marker put back");
    let d = prepare(&sec(""), &moved).expect("served again with its marker");
    let ar = d.at_rest.expect("sealed");
    assert!(!ar.opting_in(), "a marked directory adopts nothing");
    let s = Store::open_wal_with(&moved.join("engram.wal"), Some(Arc::clone(&ar))).expect("the sealed log");
    assert_eq!(s.get(&px(), b"k"), Some(b"sealed at rest".to_vec()));
    drop(s);
    drop(ar);
    let _ = std::fs::remove_dir_all(&r);
}

/// A boot that opts a directory in adopts what it holds, and only then marks
/// it: a crash between the two leaves a directory whose log already carries
/// the keyed beacon of its adoption, and no marker. That directory is opted
/// in again at its next boot, where the key table records its opt-in begun,
/// rather than refused as one moved and stripped of its marker; moved
/// elsewhere in that state, it is refused.
#[test]
fn an_opt_in_a_crash_interrupted_is_opted_in_again_at_the_next_boot() {
    let r = root("optin-crash");
    let data = r.join("data");
    plaintext_history(&data);
    let on = "[encryption]\nat_rest = true\n";
    let d = prepare(&sec(on), &data).expect("opt in");
    let ar = d.at_rest.expect("on");
    assert!(ar.opting_in(), "an opt-in adopts what the directory holds");
    let s = Store::open_wal_with(&data.join("engram.wal"), Some(Arc::clone(&ar))).expect("adopted");
    // The crash: the adoption is durable, and the marker never written.
    drop(s);
    drop(ar);
    assert!(!data.join(MARKER).exists());
    // So what lets it through below is the opt-in the key table records, not
    // a directory that shows nothing.
    assert!(
        engram_store::sealed_at_rest_evidence(&data).is_some(),
        "the interrupted opt-in left the sign the probe refuses"
    );

    let d = prepare(&sec(on), &data).expect("an interrupted opt-in is opted in again");
    let ar = d.at_rest.expect("on");
    assert!(ar.opting_in() && d.held_plaintext, "the interrupted opt-in adopts again");
    let s = Store::open_wal_with(&data.join("engram.wal"), Some(Arc::clone(&ar))).expect("adopted again");
    engram_server::at_rest::complete_opt_in(&data, &ar).expect("the opt-in completes");
    assert_eq!(s.get(&px(), b"old"), Some(b"from before".to_vec()));
    drop(s);
    drop(ar);
    assert!(data.join(MARKER).exists());

    // Interrupted again, then moved: refused where nothing records its opt-in.
    let other = r.join("other");
    std::fs::create_dir_all(&other).expect("dir");
    plaintext_history(&other);
    let ar = prepare(&sec(on), &other).expect("opt in").at_rest.expect("on");
    drop(Store::open_wal_with(&other.join("engram.wal"), Some(Arc::clone(&ar))).expect("adopted"));
    drop(ar);
    let moved = r.join("moved");
    std::fs::rename(&other, &moved).expect("moved");
    std::fs::rename(r.join("other.keys"), r.join("moved.keys")).expect("its keys with it");
    let e = prepare(&sec(on), &moved).err().expect("an interrupted opt-in moved elsewhere was opted in");
    assert!(e.contains(MARKER) && e.contains(&moved.display().to_string()), "{e}");
    let _ = std::fs::remove_dir_all(&r);
}

/// A directory encrypted by a build from before keys per namespace
/// (remediation plan NEW-3) holds values sealed under its tenants' keys,
/// which this build opens under none: it is refused at the boot, by name,
/// rather than failing at the first value it reads. Its marker, as that
/// build wrote it, is all that tells it apart.
#[test]
fn a_directory_encrypted_before_keys_per_namespace_is_refused_by_name() {
    let r = root("before-ns-keys");
    prepare(&sec(""), &r.join("data")).expect("first boot, encrypted");
    // What the marker said before keys per namespace.
    std::fs::write(
        r.join("data").join(MARKER),
        b"this data directory is encrypted at rest; it is served only with its keys\n",
    )
    .expect("the earlier marker");
    let e = prepare(&sec(""), &r.join("data"))
        .err()
        .expect("a directory encrypted before keys per namespace was served");
    assert!(e.contains("before keys per namespace"), "{e}");
    let _ = std::fs::remove_dir_all(&r);
}

/// The shipped binary over `data`, configured by `config`, once it says
/// where it listens; and what it said.
struct Served {
    child: std::process::Child,
    addr: std::net::SocketAddr,
}

impl Served {
    fn start(config: &Path, data: &Path) -> Served {
        use std::io::BufRead;
        let mut child = std::process::Command::new(env!("CARGO_BIN_EXE_engram-server"))
            .arg("127.0.0.1:0")
            .arg("--config")
            .arg(config)
            .arg("--data-dir")
            .arg(data)
            .stderr(std::process::Stdio::piped())
            .spawn()
            .expect("spawn the server");
        let (tx, lines) = std::sync::mpsc::channel();
        let err = child.stderr.take().expect("stderr");
        // Read for as long as the server writes, after it listens too: the
        // pipe is let go only when the server is, so its stderr never fills
        // or closes under it. What it says once it listens is let go.
        std::thread::spawn(move || {
            for l in std::io::BufReader::new(err).lines().map_while(Result::ok) {
                let _ = tx.send(l);
            }
        });
        let mut said = Vec::new();
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(60);
        let line = loop {
            match lines.recv_timeout(deadline.saturating_duration_since(std::time::Instant::now())) {
                Ok(l) if l.contains("listening on") => break l,
                Ok(l) => said.push(l),
                Err(_) => {
                    let _ = child.kill();
                    let _ = child.wait();
                    panic!("the server never listened:\n{}", said.join("\n"));
                }
            }
        };
        let addr = line.rsplit("://").next().expect("an address").trim().parse().expect("the address");
        Served { child, addr }
    }
}

impl Drop for Served {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

/// The shipped binary over `data`, configured by `config`, given a minute to
/// refuse to start: its exit status and what it said on stderr. One still
/// running a minute on is serving, and fails the test as `served`, killed,
/// rather than holding it until someone notices.
fn refused(config: &Path, data: &Path, served: &str) -> (Option<i32>, String) {
    let mut child = std::process::Command::new(env!("CARGO_BIN_EXE_engram-server"))
        .args(["127.0.0.1:0", "--config"])
        .arg(config)
        .arg("--data-dir")
        .arg(data)
        .stderr(std::process::Stdio::piped())
        .spawn()
        .expect("spawn the server");
    let mut err = child.stderr.take().expect("stderr");
    let said = std::thread::spawn(move || {
        let mut s = String::new();
        let _ = std::io::Read::read_to_string(&mut err, &mut s);
        s
    });
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(60);
    let status = loop {
        if let Some(status) = child.try_wait().expect("the server's status") {
            break status;
        }
        if std::time::Instant::now() >= deadline {
            let _ = child.kill();
            let _ = child.wait();
            panic!("{served}: it was still running a minute on\n{}", said.join().unwrap_or_default());
        }
        std::thread::sleep(std::time::Duration::from_millis(50));
    };
    (status.code(), said.join().unwrap_or_default())
}

/// Whether any file under `dir` holds `needle`.
fn held_under(dir: &Path, needle: &[u8]) -> bool {
    std::fs::read_dir(dir).into_iter().flatten().flatten().any(|e| {
        let p = e.path();
        if p.is_dir() {
            held_under(&p, needle)
        } else {
            std::fs::read(&p).is_ok_and(|b| b.windows(needle.len()).any(|w| w == needle))
        }
    })
}

/// `[encryption] at_rest`, at the shipped binary served over TLS (ledger
/// L-1722): a data directory served with encryption at rest off holds
/// plaintext; served with `at_rest = true`, it opts in, still serves what it
/// held, and seals what is written from then on; served with it off once
/// more, it is refused by name.
#[test]
fn the_served_binary_keeps_a_plaintext_directory_until_it_opts_in_and_then_cannot_go_back() {
    let r = root("served");
    let data = r.join("data");
    let conf = |name: &str, at_rest: &str| {
        let p = r.join(format!("{name}.toml"));
        std::fs::write(
            &p,
            format!("[auth]\nmode = \"off\"\n[encryption]\nat_rest = {at_rest}\n\n{}", engram_test_tls::pki().tls_section()),
        )
        .expect("write the configuration");
        p
    };
    let (off, on) = (conf("off", "false"), conf("on", "true"));
    {
        let served = Served::start(&off, &data);
        let mut c = engram_test_tls::connect(served.addr).expect("connect over TLS");
        c.run("CREATE (:Note {text: 'from before'})").expect("a write with encryption off");
    }
    assert!(!data.join(MARKER).exists(), "a directory served with encryption off was marked sealed");
    assert!(held_under(&data, b"from before"), "a write with encryption off is not in the directory in plaintext");
    {
        let served = Served::start(&on, &data);
        let mut c = engram_test_tls::connect(served.addr).expect("connect over TLS");
        assert_eq!(
            c.run("MATCH (n:Note {text: 'from before'}) RETURN n").expect("a read of what was written before"),
            1,
            "the opted-in directory no longer serves what it held"
        );
        c.run("CREATE (:Note {text: 'sealed now'})").expect("a write after opting in");
        assert!(data.join(MARKER).exists(), "the opt-in left no marker once it served");
    }
    assert!(!held_under(&data, b"sealed now"), "a write after opting in reached the directory in plaintext");
    let (code, said) = refused(&off, &data, "an opted-in directory was served with encryption off");
    assert_eq!(code, Some(2), "an opted-in directory was served with encryption off: {said}");
    assert!(said.contains("encryption at rest off"), "refused, but not by name: {said}");
    let _ = std::fs::remove_dir_all(&r);
}
