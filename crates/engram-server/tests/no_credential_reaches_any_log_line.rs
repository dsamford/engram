#![allow(clippy::disallowed_methods)]
//! No credential reaches any log line (the posture review's verification gap
//! "no credential in any log line, run on the binary"; remediation V9).
//!
//! A credential the server is handed is checked and forgotten: a password
//! against its verifier, a bearer token against its issuer's keys and its
//! introspection endpoint. Neither is written anywhere — not to stderr, which
//! on a container platform is a log pipeline; not to the audit trail or its
//! export, which a SIEM keeps for years; not to the data directory or the
//! keystore. The unit tests check what a credential's `Debug` prints; this
//! runs the shipped binary with every place a credential could land switched
//! on — local accounts, a bearer issuer with introspection, the audit trail
//! with a JSON Lines export, a configured keystore — and logs on with
//! passwords and tokens that succeed and fail, each a distinctive marker, two
//! of them 40 KiB (past the size limit that refuses a credential unread), and
//! two that the wire refuses before any authenticator sees them: a LOGON on a
//! session already logged on, and credentials that are not UTF-8. Then it
//! reads every byte the run left behind for every marker: raw, in hex, as
//! Rust's `{:?}` prints a byte buffer, and in base64 at each alignment it
//! could take inside a longer encoding — and a secret's first and last few
//! characters alone, raw, which a log that "redacted" it would still print.
//! The audit chain is sealed, so its records are opened under the audit key
//! and read as well; so are the audit subject table and its parties, which
//! are opened under the audit key and read too, and so is what every party
//! the chain names resolves to in them. The trail puts off writing parties
//! minted soon after its last write, and a killed server never writes what
//! it put off, so each boot is stopped only once the table on disk resolves
//! every party its chain names: the principals its refused logins claimed
//! among them, where a password sent as a principal would be.
//!
//! The run is made twice. In the first, encryption at rest is OFF for the
//! data directory, so what the store writes is in its files as written and
//! the scan of the files reads it. In the second it is ON, as production
//! runs: a credential the store wrote would then be ciphertext no scan of the
//! files can match, so once the server has stopped the data directory is
//! opened again under its keys, and every value its log holds is read back at
//! the point it was written, under its own graph's key view, and scanned.
//! That run's export is pseudonymous, so the opened subject table is the one
//! readable place a subject is written. That sealing leaves nothing readable
//! on disk is `no_sealed_realm_leaves_a_plaintext_marker_on_disk`'s to show.
//!
//! A scan that finds nothing proves nothing unless it could have found
//! something, so the run's positive controls must be found: the subjects that
//! logged on, which the opened subject table holds and the resolved export
//! names; the principal a refused login claimed that no account has, which
//! the opened parties hold; the scratch directory's name, which the boot
//! prints and the configuration record carries; a property the accepted
//! session writes, which the data directory must hold as written — or,
//! sealed, which its opened values must hold and none of its files; and a
//! control marker the test plants, in each form, in each place the scan
//! reads. The server's output is captured as bytes, so a line that is not
//! UTF-8 — a dumped frame, say — is scanned like any other.

#[path = "../../engram-oidc/tests/support/issuer.rs"]
mod issuer;

use std::collections::BTreeSet;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::mpsc::{Receiver, RecvTimeoutError, Sender, channel};
use std::sync::{Arc, LazyLock};
use std::time::{Duration, Instant};

use base64::Engine as _;
use base64::engine::general_purpose::{STANDARD, STANDARD_NO_PAD, URL_SAFE_NO_PAD};
use engram_audit::{KeyRingCipher, Pseudonym, Subjects, open_entry};
use engram_bolt::{Decoder, Pack};
use engram_crypto::KeyRing;
use engram_cypher::Value;
use engram_key::KeyPrefix;
use engram_server::config::SecurityConfig;
use engram_store::{AtRest, KeyView, Store, with_key_view};
use engram_test_tls::{Stream, pki};
use issuer::MockIssuer;
use serde_json::json;

/// In the scratch directory's name, so every path the server prints or
/// records carries it: the positive control for stderr and the chain.
const SCRATCH_TAG: &str = "engram-v9-scratch-4d1f8a";

/// One run of the binary: its name, and whether its data directory is sealed
/// at rest.
#[derive(Clone, Copy)]
struct Arm {
    name: &'static str,
    at_rest: bool,
}

/// Encryption at rest off, and an export that names subjects: what the store
/// writes is in its files as written.
const PLAIN: Arm = Arm {
    name: "plain",
    at_rest: false,
};

/// Encryption at rest on, and an export that names pseudonyms only: what
/// production runs, where a credential the store wrote, or the subject table
/// took, would be readable only under the keys.
const SEALED: Arm = Arm {
    name: "sealed",
    at_rest: true,
};

struct Scratch(PathBuf);

impl Scratch {
    fn new(arm: Arm) -> Scratch {
        let root = std::env::temp_dir().join(format!("{SCRATCH_TAG}-{}-{}", arm.name, std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        for d in ["conf", "data", "keys", "audit", "beacons", "export", "opened"] {
            std::fs::create_dir_all(root.join(d)).expect("dir");
        }
        Scratch(root)
    }
    /// `rel`, joined a component at a time, so the path prints as a directory
    /// walk prints it on every platform.
    fn p(&self, rel: &str) -> PathBuf {
        rel.split('/').fold(self.0.clone(), |p, c| p.join(c))
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

// ─── The markers ────────────────────────────────────────────────────────────

/// The local account's subject, and the bearer principal's: not credentials,
/// and named by the resolved export — a positive control.
const LOCAL_SUBJECT: &str = "v9-subject-alice-5b8d2e";
const BEARER_SUBJECT: &str = "v9-subject-sam-3e7a90";
/// The principal a refused login claims that no account has: not a
/// credential, and held among the subject table's parties — a positive
/// control for them.
const UNKNOWN_PRINCIPAL: &str = "v9-nobody";

// Each secret below starts and ends with FRAGMENT random characters, letters
// among them that no hex dump holds, so either end alone is a marker too: a
// log that kept only a prefix or a suffix of a secret is still found.
const PASSWORD_ACCEPTED: &str = "qk7wzx3m-v9-password-accepted-rt8vjn2p";
const PASSWORD_WRONG: &str = "hx4tpq9w-v9-password-wrong-mz6ykr3s";
const PASSWORD_UNKNOWN_PRINCIPAL: &str = "vn2jqw8x-v9-password-nobody-ks5tzh7r";
const PASSWORD_IN_HELLO: &str = "wy6mrk2q-v9-password-in-hello-jp9xvt4z";
/// Sent in a second LOGON on a session already logged on, which the wire
/// refuses before any authenticator sees it.
const PASSWORD_ON_A_READY_SESSION: &str = "jr8wqx5k-v9-password-again-pv3tzm6y";
/// The head of a credentials string whose last byte is no UTF-8, which the
/// decoder refuses at the wire.
const PASSWORD_NOT_UTF8: &str = "mq4zjw7t-v9-password-not-utf8-hk2xrv9s";
/// The unit a 40 KiB password repeats: whatever fragment of it were written,
/// one longer than two units holds a whole one; and the password ends with a
/// whole unit, so it starts and ends as the unit does.
const OVERSIZED_PASSWORD_UNIT: &str = "tz3kqv7h-v9-oversized-password-xw5rmj8n";
const BEARER_GARBAGE: &str = "rx9vkz4m-v9-bearer-not-a-token-wq7tjp3h";
const OVERSIZED_BEARER_UNIT: &str = "kw5xjq2r-v9-oversized-bearer-zt8mvh4p";
/// The server's own credential: the secret it introspects with, which it
/// reads from a file and sends only to the issuer.
const INTROSPECTION_SECRET: &str = "py7qzk3w-v9-introspection-secret-xr4jtm9v";
/// Planted by the test after the run, in every form, in every place read.
const CONTROL: &str = "zv6wqk8j-v9-control-planted-tm3xrp5y";
/// Written through the accepted session as a node's property: the positive
/// control for the data directory, which must hold what the store wrote.
const STORE_CONTROL: &str = "v9-control-written-through-the-store-6d2f9a";

/// How many characters at either end of a secret identify it alone: as few
/// as a log that "redacts" a secret might keep, and too many to occur by
/// chance in sealed or random bytes.
const FRAGMENT: usize = 8;

const AUD: &str = "engram";
/// Where a token carries the roles of [`AUD`], the project: its own claim,
/// which the server reads by default.
const ROLES: &str = "urn:zitadel:iam:org:project:engram:roles";
const OPERATOR: &str = "org-operator";
/// Past the 16 KiB a credential may be, which refuses it unread and on the
/// record, and inside the 64 KiB a message may be before LOGON succeeds
/// (remediation plan M6), past which the wire refuses the whole message
/// before it is decoded. It was 70 KiB, which that cap now drops unanswered.
const OVERSIZE: usize = 40 * 1024;

/// A secret, and every form it is looked for in.
struct Marker {
    name: String,
    forms: Vec<(String, Vec<u8>)>,
}

impl Marker {
    fn new(name: &str, value: &[u8]) -> Marker {
        Marker {
            name: name.to_string(),
            forms: forms(value),
        }
    }

    /// A secret a person or the server chose: every form of it, and, raw, its
    /// first and last [`FRAGMENT`] characters alone — what a log that
    /// "redacted" it to a prefix or a suffix would still print.
    fn secret(name: &str, value: &str) -> Marker {
        let mut m = Marker::new(name, value.as_bytes());
        let b = value.as_bytes();
        for (end, fragment) in [("first", &b[..FRAGMENT]), ("last", &b[b.len() - FRAGMENT..])] {
            // A hex digest or dump, which the trail and the export hold
            // plenty of, can never hold a fragment with a letter past `f`.
            assert!(
                fragment.iter().any(|c| !c.is_ascii_hexdigit()),
                "{name}'s {end} {FRAGMENT} characters could occur in a hex dump by chance"
            );
            m.forms.push((format!("its {end} {FRAGMENT} characters, raw"), fragment.to_vec()));
        }
        m
    }

    /// A signed token: the whole of it, and its claims and signature alone —
    /// what a log that printed part of a token would print — in every form.
    fn token(name: &str, token: &str) -> Marker {
        let mut m = Marker::new(name, token.as_bytes());
        let parts: Vec<&str> = token.split('.').collect();
        assert_eq!(parts.len(), 3, "{name} is a compact JWS");
        for (part, text) in [("claims", parts[1]), ("signature", parts[2])] {
            m.forms
                .extend(forms(text.as_bytes()).into_iter().map(|(f, b)| (format!("{part} segment, {f}"), b)));
        }
        let signature = URL_SAFE_NO_PAD.decode(parts[2]).expect("the signature is base64url");
        m.forms
            .extend(forms(&signature).into_iter().map(|(f, b)| (format!("signature bytes, {f}"), b)));
        m
    }
}

/// `value` raw, in hex of either case, as `{:?}` prints a byte buffer, and in
/// base64 (standard and URL-safe) at each of the three byte offsets it could
/// start at inside a longer encoding — each trimmed to the characters that
/// depend on `value` alone.
fn forms(value: &[u8]) -> Vec<(String, Vec<u8>)> {
    let hex: String = value.iter().map(|b| format!("{b:02x}")).collect();
    // The inside of `{:?}` on a `[u8]` or a `Vec<u8>`, which is how a secret
    // read as bytes (a file reference's contents, a UTF-8 error) would print:
    // "[118, 57, ...]", found inside a longer buffer too.
    let debug: Vec<String> = value.iter().map(|b| b.to_string()).collect();
    let mut out = vec![
        ("raw".to_string(), value.to_vec()),
        ("hex".to_string(), hex.clone().into_bytes()),
        ("HEX".to_string(), hex.to_ascii_uppercase().into_bytes()),
        ("debug bytes".to_string(), debug.join(", ").into_bytes()),
    ];
    for alphabet in ["base64", "base64url"] {
        for offset in 0..3 {
            let mut shifted = vec![0u8; offset];
            shifted.extend_from_slice(value);
            let text = if alphabet == "base64" {
                STANDARD_NO_PAD.encode(&shifted)
            } else {
                URL_SAFE_NO_PAD.encode(&shifted)
            };
            // Characters of a group holding a byte before `value` depend on
            // that byte, and those of a trailing partial group on the bytes
            // after it: only the whole groups in between are fixed.
            let from = if offset == 0 { 0 } else { 4 };
            let to = shifted.len() / 3 * 4;
            let form = text.as_bytes()[from..to].to_vec();
            if !out.iter().any(|(_, b)| *b == form) {
                out.push((format!("{alphabet} at offset {offset}"), form));
            }
        }
    }
    out
}

fn contains(hay: &[u8], needle: &[u8]) -> bool {
    let Some((&first, rest)) = needle.split_first() else {
        return false;
    };
    let mut at = 0;
    while let Some(i) = hay[at..].iter().position(|&b| b == first) {
        let start = at + i;
        if hay[start + 1..].starts_with(rest) {
            return true;
        }
        at = start + 1;
    }
    false
}

/// Every `(marker, form, place)` at which a marker was found.
fn found(markers: &[Marker], places: &[(String, Vec<u8>)]) -> Vec<(String, String, String)> {
    let mut out = Vec::new();
    for (place, bytes) in places {
        for m in markers {
            for (form, needle) in &m.forms {
                if contains(bytes, needle) {
                    out.push((m.name.clone(), form.clone(), place.clone()));
                }
            }
        }
    }
    out
}

/// Every file under `dir`, recursively.
fn files(dir: &Path) -> Vec<PathBuf> {
    let mut out = Vec::new();
    for e in std::fs::read_dir(dir).into_iter().flatten().flatten() {
        let p = e.path();
        if p.is_dir() {
            out.extend(files(&p));
        } else {
            out.push(p);
        }
    }
    out
}

// ─── The binary ─────────────────────────────────────────────────────────────

/// What a reader thread hands on: a line of the server's output as the bytes
/// it wrote, its newline included — or why the read stopped early.
type Said = Result<Vec<u8>, String>;

/// Hand on every byte `stream` yields, a line at a time, until it ends.
///
/// Bytes, not text: `lines()` stops at the first line that is not UTF-8 —
/// a dumped frame, or a signature's raw bytes — and everything printed from
/// there on would go unread while the scan passed. A read that fails is
/// handed on too, after what it read, so the test fails rather than scanning
/// part of the output.
fn capture(stream: impl Read, tx: &Sender<Said>) {
    let mut r = BufReader::new(stream);
    loop {
        let mut line = Vec::new();
        let read = r.read_until(b'\n', &mut line);
        if !line.is_empty() && tx.send(Ok(line)).is_err() {
            return;
        }
        match read {
            Ok(0) => return,
            Ok(_) => {}
            Err(e) => {
                let _ = tx.send(Err(e.to_string()));
                return;
            }
        }
    }
}

/// A process of the binary and every line it printed, on either stream.
struct Run {
    child: Child,
    lines: Receiver<Said>,
    said: Vec<Vec<u8>>,
}

impl Run {
    fn start(config: &Path, data: &Path) -> Run {
        // The operator step after a kill: the dead server's lock (see the
        // store's `dirlock`) is stale, and is removed.
        let _ = std::fs::remove_file(data.join(engram_store::dirlock::LOCK_FILE));
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_engram-server"));
        cmd.arg("127.0.0.1:0")
            .arg("--data-dir")
            .arg(data)
            .arg("--config")
            .arg(config)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        // Whatever the environment running the tests carries, no diagnostic
        // is switched on that this test did not ask for.
        for v in ["ENGRAM_TRACE_STATEMENTS", "ENGRAM_TRACE_COUNTERS", "ENGRAM_TRACE_PLAN", "ENGRAM_TRACE_MARKER"] {
            cmd.env_remove(v);
        }
        let mut child = cmd.spawn().expect("spawn the server");
        let (tx, lines) = channel();
        let out = child.stdout.take().expect("stdout");
        let err = child.stderr.take().expect("stderr");
        let tx2 = tx.clone();
        std::thread::spawn(move || capture(out, &tx2));
        std::thread::spawn(move || capture(err, &tx));
        Run {
            child,
            lines,
            said: Vec::new(),
        }
    }

    /// Wait until the server answers HELLO — it prints "listening on" once
    /// its boot is done, and a HELLO answered is what serving is — and
    /// return its address.
    fn serving(&mut self) -> SocketAddr {
        let deadline = Instant::now() + Duration::from_secs(90);
        let line = loop {
            let left = deadline.saturating_duration_since(Instant::now());
            match self.lines.recv_timeout(left.min(Duration::from_millis(200))) {
                Ok(Ok(l)) => {
                    let text = String::from_utf8_lossy(&l).into_owned();
                    self.said.push(l);
                    if text.contains("listening on") {
                        break text;
                    }
                }
                Ok(Err(e)) => panic!("reading the server's output failed: {e}\n{}", self.text()),
                Err(RecvTimeoutError::Disconnected) => panic!("the server exited:\n{}", self.text()),
                Err(RecvTimeoutError::Timeout) => {
                    assert!(Instant::now() < deadline, "the server never listened:\n{}", self.text());
                }
            }
        };
        let addr: SocketAddr = line
            .rsplit("://")
            .next()
            .expect("an address")
            .trim()
            .parse()
            .expect("the listening address");
        loop {
            if hello(addr).is_some() {
                return addr;
            }
            assert!(
                self.child.try_wait().expect("try_wait").is_none(),
                "the server exited:\n{}",
                self.text()
            );
            assert!(Instant::now() < deadline, "the server never served:\n{}", self.text());
            std::thread::sleep(Duration::from_millis(50));
        }
    }

    /// Stop the server and return every byte it printed, to the end of both
    /// streams. A read that failed may have lost some, so it fails the test.
    fn stop(mut self) -> Vec<u8> {
        let _ = self.child.kill();
        let _ = self.child.wait();
        let deadline = Instant::now() + Duration::from_secs(10);
        while let Ok(l) = self.lines.recv_timeout(deadline.saturating_duration_since(Instant::now())) {
            match l {
                Ok(l) => self.said.push(l),
                Err(e) => panic!("reading the server's output failed: {e}\n{}", self.text()),
            }
        }
        std::mem::take(&mut self.said).concat()
    }

    fn text(&self) -> String {
        String::from_utf8_lossy(&self.said.concat()).into_owned()
    }
}

impl Drop for Run {
    /// A failing test never leaves a server running.
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

// ─── Wire ───────────────────────────────────────────────────────────────────

/// Bolt 5.4, which authenticates in LOGON.
const V54: [u8; 20] = [0x60, 0x60, 0xB0, 0x17, 0, 0, 4, 5, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];
/// Bolt 5.0 alone: no LOGON, so HELLO carries the credentials.
const V50: [u8; 20] = [0x60, 0x60, 0xB0, 0x17, 0, 0, 0, 5, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];

const RATE_LIMITED: &str = "Neo.ClientError.Security.AuthenticationRateLimit";
const UNAUTHORIZED: &str = "Neo.ClientError.Security.Unauthorized";
const TOKEN_EXPIRED: &str = "Neo.ClientError.Security.TokenExpired";

const HELLO: u8 = 0x01;
const LOGON: u8 = 0x6A;
const RUN: u8 = 0x10;
const PULL: u8 = 0x3F;
const SUCCESS: u8 = 0x70;
const RECORD: u8 = 0x71;
const FAILURE: u8 = 0x7F;

fn msg(tag: u8, fields: Vec<Pack>) -> Vec<u8> {
    let mut payload = Vec::new();
    engram_bolt::packstream::encode_struct(tag, &fields, &mut payload).expect("encode");
    chunked(&payload)
}

/// One message, in as many chunks as it needs.
fn chunked(payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(payload.len() + 8);
    for chunk in payload.chunks(usize::from(u16::MAX)) {
        out.extend_from_slice(&(chunk.len() as u16).to_be_bytes());
        out.extend_from_slice(chunk);
    }
    out.extend_from_slice(&[0, 0]);
    out
}

/// A LOGON whose credentials string is `head` and then a byte no UTF-8 text
/// holds, its declared length covering both. No `Value` holds such a string,
/// so the message is packed by hand; the server's decoder refuses it.
fn logon_not_utf8(principal: &str, head: &str) -> Vec<u8> {
    fn string(b: &[u8], out: &mut Vec<u8>) {
        match b.len() {
            n if n < 16 => out.push(0x80 | n as u8),
            n if n < 256 => out.extend_from_slice(&[0xD0, n as u8]),
            n => {
                out.push(0xD1);
                out.extend_from_slice(&(n as u16).to_be_bytes());
            }
        }
        out.extend_from_slice(b);
    }
    let mut credentials = head.as_bytes().to_vec();
    credentials.push(0xFF);
    // A structure of one field, LOGON, whose field is a map of three.
    let mut payload = vec![0xB1, LOGON, 0xA3];
    for (k, v) in [
        (&b"scheme"[..], &b"basic"[..]),
        (&b"principal"[..], principal.as_bytes()),
        (&b"credentials"[..], &credentials[..]),
    ] {
        string(k, &mut payload);
        string(v, &mut payload);
    }
    chunked(&payload)
}

fn map(pairs: &[(&str, Value)]) -> Pack {
    Pack::Value(Value::Map(
        pairs.iter().map(|(k, v)| (k.to_string(), v.clone())).collect(),
    ))
}

fn s(v: &str) -> Value {
    Value::Str(v.into())
}

/// The next message's tag and fields; `None` when the connection fails first.
fn read_one(sock: &mut impl Read) -> Option<(u8, Vec<Value>)> {
    let mut payload = Vec::new();
    loop {
        let mut h = [0u8; 2];
        sock.read_exact(&mut h).ok()?;
        let size = u16::from_be_bytes(h) as usize;
        if size == 0 {
            if payload.is_empty() {
                continue;
            }
            let Ok(Pack::Struct { tag, fields }) = Decoder::new(&payload).decode() else {
                panic!("an undecodable message");
            };
            return Some((tag, fields.into_iter().filter_map(|f| f.into_value().ok()).collect()));
        }
        let mut chunk = vec![0u8; size];
        sock.read_exact(&mut chunk).ok()?;
        payload.extend_from_slice(&chunk);
    }
}

fn code_of(f: &[Value]) -> String {
    match f.first() {
        Some(Value::Map(m)) => match m.get("code") {
            Some(Value::Str(c)) => c.clone(),
            _ => String::new(),
        },
        _ => String::new(),
    }
}

/// A connection that has said HELLO at 5.4 and been answered — which only a
/// server past its boot does. `None` on any failure.
fn hello(addr: SocketAddr) -> Option<Stream> {
    let mut sock = engram_test_tls::stream(addr).ok()?;
    sock.set_read_timeout(Some(Duration::from_secs(20))).ok()?;
    sock.write_all(&V54).ok()?;
    let mut v = [0u8; 4];
    sock.read_exact(&mut v).ok()?;
    sock.write_all(&msg(HELLO, vec![map(&[])])).ok()?;
    (read_one(&mut sock)?.0 == SUCCESS).then_some(sock)
}

/// A connection ready for credentials: at 5.4, HELLO said and answered; with
/// `in_hello`, 5.0 negotiated and nothing said yet.
fn open(addr: SocketAddr, in_hello: bool) -> Stream {
    let mut sock = engram_test_tls::stream(addr).expect("connect");
    sock.set_read_timeout(Some(Duration::from_secs(30))).expect("timeout");
    let mut v = [0u8; 4];
    if in_hello {
        sock.write_all(&V50).expect("handshake");
        sock.read_exact(&mut v).expect("version");
        assert_eq!(v, [0, 0, 0, 5], "5.0 is negotiated");
    } else {
        sock.write_all(&V54).expect("handshake");
        sock.read_exact(&mut v).expect("version");
        sock.write_all(&msg(HELLO, vec![map(&[])])).expect("hello");
        assert_eq!(read_one(&mut sock).map(|r| r.0), Some(SUCCESS), "HELLO is answered");
    }
    sock
}

/// How a credential was answered.
#[derive(Debug, PartialEq, Eq)]
enum Answer {
    Accepted,
    Refused(String),
    /// The connection closed with no answer: the wire refused the message.
    Dropped,
}

/// Present `auth` — in LOGON, or with `in_hello` in a 5.0 HELLO — and return
/// the answer.
fn present(addr: SocketAddr, in_hello: bool, auth: &[(&str, Value)]) -> Answer {
    present_message(addr, in_hello, &msg(if in_hello { HELLO } else { LOGON }, vec![map(auth)]))
}

/// Present `message`, a LOGON or with `in_hello` a 5.0 HELLO, and return the
/// answer. A throttled attempt reached no authenticator, so it is made again
/// once the backoff has passed: every credential here is checked, not merely
/// throttled.
fn present_message(addr: SocketAddr, in_hello: bool, message: &[u8]) -> Answer {
    let deadline = Instant::now() + Duration::from_secs(120);
    loop {
        let mut sock = open(addr, in_hello);
        sock.write_all(message).expect("the credentials");
        let answer = match read_one(&mut sock) {
            Some((SUCCESS, _)) => Answer::Accepted,
            Some((FAILURE, f)) => Answer::Refused(code_of(&f)),
            Some((t, f)) => panic!("an unexpected reply 0x{t:02X}: {f:?}"),
            None => Answer::Dropped,
        };
        match &answer {
            Answer::Refused(code) if code == RATE_LIMITED => {
                assert!(Instant::now() < deadline, "the throttle never let the attempt through");
                std::thread::sleep(Duration::from_millis(250));
            }
            _ => return answer,
        }
    }
}

/// A session `auth` logged on, which it must.
fn session(addr: SocketAddr, auth: &[(&str, Value)]) -> Stream {
    let mut sock = open(addr, false);
    sock.write_all(&msg(LOGON, vec![map(auth)])).expect("logon");
    match read_one(&mut sock) {
        Some((SUCCESS, _)) => sock,
        other => panic!("the logon was answered {other:?}"),
    }
}

/// RUN `query` with `params` on `sock` and PULL every record: both succeed.
fn cypher(sock: &mut Stream, query: &str, params: &[(&str, Value)]) {
    sock.write_all(&msg(RUN, vec![Pack::Value(s(query)), map(params), map(&[])]))
        .expect("run");
    sock.write_all(&msg(PULL, vec![map(&[("n", Value::Int(-1))])]))
        .expect("pull");
    for what in ["RUN", "PULL"] {
        loop {
            match read_one(sock) {
                Some((RECORD, _)) => {}
                Some((SUCCESS, _)) => break,
                other => panic!("the {what} of {query} was answered {other:?}"),
            }
        }
    }
}

fn basic(principal: &str, password: &str) -> Vec<(&'static str, Value)> {
    vec![("scheme", s("basic")), ("principal", s(principal)), ("credentials", s(password))]
}

fn bearer(token: &str) -> Vec<(&'static str, Value)> {
    vec![("scheme", s("bearer")), ("credentials", s(token))]
}

fn refused(a: &Answer) -> bool {
    matches!(a, Answer::Refused(c) if c == UNAUTHORIZED || c == TOKEN_EXPIRED)
}

fn now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .expect("clock")
        .as_secs()
}

/// A token for `sub` holding the security administrator's role in the
/// operator's organisation, stepped up, from `iss`, living `from..until`.
fn token(idp: &MockIssuer, iss: &str, sub: &str, from: u64, until: u64) -> String {
    idp.token(&json!({
        "iss": iss,
        "sub": sub,
        "aud": [AUD],
        "iat": from,
        "exp": until,
        "amr": ["pwd", "mfa"],
        "urn:zitadel:iam:user:resourceowner:id": OPERATOR,
        ROLES: { "security_admin": { OPERATOR: "operator.example" } },
    }))
}

/// The records of `event` in the export `text`, each counted once by its
/// sequence number. The exporter writes a batch before it moves its cursor,
/// so a server killed between the two exports the batch again at its next
/// boot, and counting lines would count those twice. A line still being
/// written does not parse, and is counted once it is whole.
fn exported(text: &str, event: &str) -> usize {
    text.lines()
        .filter_map(|l| serde_json::from_str::<serde_json::Value>(l).ok())
        .filter(|r| r["event"] == event)
        .filter_map(|r| r["seq"].as_u64())
        .collect::<BTreeSet<u64>>()
        .len()
}

/// Wait until the export holds `n` records of `event`: a record not yet
/// exported when the server is stopped would be a record the scan never read.
fn await_exported(d: &Scratch, event: &str, n: usize, run: &Run) {
    let deadline = Instant::now() + Duration::from_secs(30);
    let held = || exported(&std::fs::read_to_string(d.p("export/audit.jsonl")).unwrap_or_default(), event);
    while held() < n {
        assert!(
            Instant::now() < deadline,
            "the export holds {} {event} record(s), not {n}:\n{}",
            held(),
            run.text()
        );
        std::thread::sleep(Duration::from_millis(50));
    }
}

/// Wait until the export holds at least `n` records of `event` and no more
/// are arriving, and return how many it holds. Failed logins from one address
/// are counted into one record an interval after the first of each cause
/// (remediation plan M28), and that count is written when the interval ends
/// or the trail stops — never by a server killed first, as these are. So a
/// refusal repeating an earlier one's cause has no record of its own to wait
/// for: what the server writes before it is stopped is each cause's first.
///
/// Settled is a fact read, not a silence taken for one: the export holds as
/// many as the chain, twice over half a second. A record is on the chain
/// before it is answered, and in the export a pass later, or later still
/// while records wait (ledger L-2552): half a second without a new line was
/// taken for the end of them, the server killed, and the chain then held one
/// the export had not been given yet. The chain is read beside the server, as
/// [`await_parties`] reads it; bounded by what the trail puts its files off
/// for at most, and ten seconds for a busy machine.
fn await_settled(d: &Scratch, sec: &SecurityConfig, event: &str, n: usize, run: &Run) -> usize {
    await_exported(d, event, n, run);
    let ring = engram_server::audit::existing_ring(sec.keys.as_ref().expect("keys"), false)
        .expect("the keystore opens beside the server");
    let cipher = KeyRingCipher::existing(ring).expect("the audit key is in it");
    let held = || exported(&std::fs::read_to_string(d.p("export/audit.jsonl")).unwrap_or_default(), event);
    let bound = Duration::from_millis(engram_server::audit::FILES_PUT_OFF_AT_MOST_MS) + Duration::from_secs(10);
    let deadline = Instant::now() + bound;
    let mut last = None;
    loop {
        let chain = Trail::open(d, &cipher).map(|t| t.events.iter().filter(|e| **e == event).count());
        let export = held();
        if chain == Ok(export) && last == Some(export) {
            return export;
        }
        last = (chain == Ok(export)).then_some(export);
        assert!(
            Instant::now() < deadline,
            "the export never held the {event} records the chain does within {bound:?}: {export} in the export, \
             {chain:?} on the chain\n{}",
            run.text()
        );
        std::thread::sleep(Duration::from_millis(500));
    }
}

/// The audit trail as its files hold it, opened under the audit key.
struct Trail {
    /// Each record's debug form, named for its sequence number.
    records: Vec<(String, Vec<u8>)>,
    /// Each record's event, by name.
    events: Vec<&'static str>,
    /// The actor of each record that has one.
    actors: Vec<Pseudonym>,
    /// Every source and every claimed principal a record names.
    parties: Vec<Pseudonym>,
    /// The subject table, and its parties, opened.
    table: Vec<u8>,
    party_table: Vec<u8>,
    /// Both, as the trail reads them.
    resolver: Subjects,
}

impl Trail {
    /// Read `d`'s chain, subject table and parties without writing to any of
    /// them — the chain scanned as a verifier scans it — so beside a server
    /// that runs as well as after it.
    fn open(d: &Scratch, cipher: &KeyRingCipher) -> Result<Trail, String> {
        let scan = engram_log::Wal::scan_file(&d.p("audit/audit.wal")).map_err(|e| format!("the chain: {e:?}"))?;
        let (mut records, mut events, mut actors, mut parties) = (Vec::new(), Vec::new(), Vec::new(), Vec::new());
        for e in &scan.entries {
            let rec = open_entry(cipher, e).map_err(|err| format!("record {} does not open: {err:?}", e.seq))?;
            events.push(rec.event.name());
            actors.extend(rec.actor);
            for p in [rec.event.source(), rec.event.claimed()].into_iter().flatten() {
                // The trail pseudonymises a party before it appends the
                // record: a name here would be one the chain holds.
                parties.push(p.pseudonym().ok_or_else(|| format!("record {} names a party by name", e.seq))?);
            }
            records.push((format!("audit record {}", e.seq), format!("{rec:?}").into_bytes()));
        }
        // Its segments and its parties opened under the audit key, as the
        // trail opens them; what they hold, written out whole.
        let resolver = engram_server::audit::read_subject_table(&d.p("audit"), cipher)?;
        let (table, party_table) = (resolver.encode(), resolver.encode_parties());
        Ok(Trail {
            records,
            events,
            actors,
            parties,
            table,
            party_table,
            resolver,
        })
    }

    /// Every party the chain names that the table does not resolve.
    fn unresolved(&self) -> usize {
        self.actors
            .iter()
            .chain(&self.parties)
            .filter(|p| self.resolver.resolve(**p).is_none())
            .count()
    }

    /// What each of `parties` resolves to, a line each.
    fn resolved(&self, parties: &[Pseudonym]) -> Vec<u8> {
        let names: Vec<String> = parties
            .iter()
            .map(|p| {
                let (issuer, subject) = self.resolver.resolve(*p).expect("every party the chain names resolves");
                format!("{issuer} {subject}")
            })
            .collect();
        names.join("\n").into_bytes()
    }
}

/// Wait — bounded — until the subject table and its parties on disk resolve
/// every party `d`'s chain names: each record's actor, and each source and
/// principal a refused login claimed.
///
/// The trail writes its subjects on the pass that mints one, but its parties
/// at once only when it last wrote them `PARTIES_WRITTEN_EVERY_MS` ago or
/// never, and otherwise once that has passed — or as it stops, which a
/// killed server never does. A boot of a second or two leaves on disk the
/// parties of its first change and none minted after it: the principals its
/// later refused logins claimed, among which a password sent as a principal
/// would be. So they are read beside the server, as a verifier reads them —
/// the key table read only, the chain scanned without a write — until none
/// is missing.
fn await_parties(d: &Scratch, sec: &SecurityConfig, run: &Run) {
    let keys = sec.keys.as_ref().expect("keys");
    let ring = engram_server::audit::existing_ring(keys, false).expect("the keystore opens beside the server");
    let cipher = KeyRingCipher::existing(ring).expect("the audit key is in it");
    let deadline = Instant::now() + Duration::from_secs(60);
    loop {
        let missing = match Trail::open(d, &cipher) {
            Ok(t) if t.unresolved() == 0 => return,
            Ok(t) => format!(
                "{} of the {} parties its chain names do not resolve",
                t.unresolved(),
                t.actors.len() + t.parties.len()
            ),
            Err(e) => e,
        };
        assert!(
            Instant::now() < deadline,
            "the trail never wrote the parties its chain names: {missing}\n{}",
            run.text()
        );
        std::thread::sleep(Duration::from_millis(200));
    }
}

/// What a run left behind, read before its scratch directory was removed.
struct Left {
    /// The server's output, and every file the run wrote as it is on disk.
    raw: Vec<(String, Vec<u8>)>,
    /// The audit chain's records, opened under the audit key.
    records: Vec<(String, Vec<u8>)>,
    /// The audit subject table and its parties, opened under the audit key,
    /// and what the chain's actors, sources and claims resolve to in them.
    subjects: Vec<(String, Vec<u8>)>,
    /// With the data directory sealed, every value its log holds, opened
    /// under its keys at the point it was written; with it plain, none.
    values: Vec<(String, Vec<u8>)>,
    /// How many values the data directory's log holds: all of them opened.
    logged: usize,
    /// Every credential the run presented, and the server's own.
    markers: Vec<Marker>,
    /// The export's file and the data directory, as the places name them.
    export: String,
    data: String,
}

impl Left {
    /// Every place the run left, raw and opened.
    fn everywhere(&self) -> Vec<&(String, Vec<u8>)> {
        self.raw.iter().chain(&self.records).chain(&self.subjects).chain(&self.values).collect()
    }
}

/// Fails, naming each, if any marker is found in `places`.
fn assert_clean(what: &str, markers: &[Marker], places: &[&(String, Vec<u8>)]) {
    let places: Vec<(String, Vec<u8>)> = places.iter().map(|&p| p.clone()).collect();
    let leaks = found(markers, &places);
    assert!(
        leaks.is_empty(),
        "a credential reached {what}:\n{}",
        leaks
            .iter()
            .map(|(m, f, p)| format!("  {m} ({f}) in {p}"))
            .collect::<Vec<_>>()
            .join("\n")
    );
}

/// Fails unless each `(control, place)` is found raw in a place whose name
/// starts with `place`: the scan reads what it looks for there.
fn assert_found(controls: &[(&str, &str)], values: &[(&str, &str)], places: &[&(String, Vec<u8>)]) {
    let markers: Vec<Marker> = values.iter().map(|(name, v)| Marker::new(name, v.as_bytes())).collect();
    let places: Vec<(String, Vec<u8>)> = places.iter().map(|&p| p.clone()).collect();
    let hits = found(&markers, &places);
    for (control, place) in controls {
        assert!(
            hits.iter().any(|(m, f, p)| m == control && f == "raw" && p.starts_with(place)),
            "the control {control} was not found in {place} — the scan cannot see what it looks for: {hits:#?}"
        );
    }
}

/// The controls a run's positive checks look for, by name.
const CONTROLS: [(&str, &str); 5] = [
    ("the local subject", LOCAL_SUBJECT),
    ("the bearer subject", BEARER_SUBJECT),
    ("the unknown principal", UNKNOWN_PRINCIPAL),
    ("the scratch directory's name", SCRATCH_TAG),
    ("the property the accepted session wrote", STORE_CONTROL),
];

/// Every file under `from`, copied to the same place under `to`.
fn copy_tree(from: &Path, to: &Path) {
    for p in files(from) {
        let at = to.join(p.strip_prefix(from).expect("under the copied directory"));
        std::fs::create_dir_all(at.parent().expect("a parent")).expect("dir");
        std::fs::copy(&p, &at).expect("copy");
    }
}

/// Every value the WAL-backed data directory `data` holds, opened under
/// `ring`'s keys, and how many there are.
///
/// The directory is copied and the copy opened as the server opens it, so
/// nothing of the original is changed. A WAL-backed store never checkpoints
/// its log, so the log holds every write the store ever took, each with the
/// coordinate and the commit point it was made at: each value is read back
/// at that point — a value overwritten later is read as it was — under a
/// statement's key view of its own graph, so it opens under that graph's key
/// and no other.
fn opened_values(data: &Path, copy: &Path, ring: &Arc<KeyRing>) -> (Vec<(String, Vec<u8>)>, usize) {
    copy_tree(data, copy);
    let wal = copy.join("engram.wal");
    let (_, on_disk, file) = engram_log::Wal::open_anchored(&wal).expect("the copied log reads");
    drop(file);
    let at_rest = AtRest::new(Arc::clone(ring), Arc::new(engram_server::unix_ms));
    let store = Store::open_wal_with(&wal, Some(Arc::clone(&at_rest))).expect("the copy opens under its keys");
    let log = store.log_tail(0);
    // Nothing was checkpointed away, or the values below it would go unread.
    assert_eq!(log.first().map(|e| e.seq), Some(0), "the data directory's log does not start at its first record");
    // A record no beacon covers is dropped at the open, and would go unread.
    let records = |entries: &[engram_log::Entry]| entries.iter().filter(|e| !engram_log::is_beacon(&e.header)).count();
    assert_eq!(
        records(&log),
        records(&on_disk),
        "the open dropped records of the log the copy holds: they would go unread"
    );
    let mut values = Vec::new();
    let mut logged = 0;
    for e in &log {
        let h = &e.header;
        if engram_log::is_beacon(h) || h.op != engram_log::Op::Put {
            continue;
        }
        logged += 1;
        // `body_len:u32 BE | body | value`, the top bit of the length saying
        // whether the value is sealed.
        let len = (u32::from_be_bytes(e.payload[..4].try_into().expect("4")) & 0x7FFF_FFFF) as usize;
        let body = &e.payload[4..4 + len];
        let prefix = KeyPrefix {
            realm: h.realm,
            namespace: h.namespace,
            kind: h.kind,
            partition: h.partition,
        };
        let view = KeyView::statement((h.realm, h.namespace), &[]);
        at_rest.resolve(&view).expect("the graph's keys resolve");
        let value = with_key_view(Arc::clone(&view), || store.get_at(&prefix, body, h.commit_ts));
        if let Some(refused) = view.refusal() {
            panic!("record {} of {}/{} did not open under its graph's key view: {refused:?}", e.seq, h.realm.0, h.namespace.0);
        }
        let value = value.unwrap_or_else(|| {
            panic!(
                "record {} of {}/{} (kind {:#04x}) was not found at its commit point {}",
                e.seq,
                h.realm.0,
                h.namespace.0,
                h.kind.byte(),
                h.commit_ts
            )
        });
        values.push((
            format!("the store's value {}/{} kind {:#04x} at {}", h.realm.0, h.namespace.0, h.kind.byte(), h.commit_ts),
            value,
        ));
    }
    (values, logged)
}

/// The run in one arm. Everything it leaves behind is read before its
/// scratch directory goes, and its own positive controls — a marker planted
/// in each form in each place — are checked here.
fn run(arm: Arm) -> Left {
    let idp = MockIssuer::start();
    let d = Scratch::new(arm);
    let lit = |rel: &str| format!("'{}'", d.p(rel).display());

    let phc = engram_authz::hash_password(PASSWORD_ACCEPTED, &engram_crypto::SystemKeyRng::new(), (64, 1, 1))
        .expect("hash");
    std::fs::write(d.p("conf/alice.phc"), format!("{phc}\n")).expect("write");
    // The one file holding a marker by design: the server's own secret, which
    // it reads from here and sends only to the issuer.
    let secret_file = d.p("conf/introspection-secret");
    std::fs::write(&secret_file, INTROSPECTION_SECRET).expect("write");
    let text = format!(
        "[auth]\nbootstrap_minutes = 0\n\n\
         [[auth.local]]\nsubject = \"{LOCAL_SUBJECT}\"\nverifier = 'file:{}'\nrealms = [1]\nroles = [\"member\"]\n\n\
         [[auth.role]]\nname = \"member\"\n\n\
         [[auth.grant]]\nrole = \"member\"\naction = \"read\"\nresource = \"realm:1\"\n\n\
         [[auth.grant]]\nrole = \"member\"\naction = \"write\"\nresource = \"realm:1\"\n\n\
         [[oidc.issuer]]\nissuer = \"{iss}\"\naudiences = [\"{AUD}\"]\nsystem_roots = false\nadmin_orgs = [\"{OPERATOR}\"]\n\n\
         [oidc.issuer.introspection]\nendpoint = \"{iss}/introspect\"\nclient_id = \"engram-v9\"\n\
         client_secret = 'file:{}'\n\n\
         [keys]\nkeystore = {}\nunlock_file = {}\nallow_colocated_unlock = true\n\n\
         [encryption]\nat_rest = {at_rest}\n\n\
         [audit]\ndir = {}\nbeacons = {}\nexport_subjects = \"{subjects}\"\n\n\
         [[audit.export]]\nkind = \"jsonl\"\npath = {}\n\n{}",
        d.p("conf/alice.phc").display(),
        secret_file.display(),
        lit("keys/keystore"),
        lit("keys/unlock"),
        lit("audit"),
        lit("beacons/beacons"),
        lit("export/audit.jsonl"),
        pki().tls_section(),
        iss = idp.issuer(),
        at_rest = arm.at_rest,
        subjects = if arm.at_rest { "pseudonymous" } else { "resolved" },
    );
    for m in [PASSWORD_ACCEPTED, INTROSPECTION_SECRET, OVERSIZED_PASSWORD_UNIT] {
        assert!(!text.contains(m), "the configuration holds no credential");
    }
    let config = d.p("conf/engram.toml");
    std::fs::write(&config, &text).expect("write the configuration");
    let sec = SecurityConfig::parse(&text).expect("the configuration parses");

    let oversized_password = OVERSIZED_PASSWORD_UNIT.repeat(OVERSIZE / OVERSIZED_PASSWORD_UNIT.len() + 1);
    let oversized_bearer = OVERSIZED_BEARER_UNIT.repeat(OVERSIZE / OVERSIZED_BEARER_UNIT.len() + 1);
    assert!(oversized_password.len() >= OVERSIZE && oversized_bearer.len() >= OVERSIZE);

    // ── The first boot: passwords ───────────────────────────────────────────
    let mut run = Run::start(&config, &d.p("data"));
    let addr = run.serving();
    // The accepted password's session writes the data directory's control,
    // then logs on again, which a session already logged on may not do: the
    // wire refuses it. So does the LOGON after it, whose credentials are not
    // UTF-8. Both are among the process's first five wire refusals, each of
    // which is logged with its error.
    let mut alice = session(addr, &basic(LOCAL_SUBJECT, PASSWORD_ACCEPTED));
    cypher(&mut alice, "CREATE (:V9Control {marker: $marker})", &[("marker", s(STORE_CONTROL))]);
    alice
        .write_all(&msg(LOGON, vec![map(&basic(LOCAL_SUBJECT, PASSWORD_ON_A_READY_SESSION))]))
        .expect("logon again");
    let again = read_one(&mut alice);
    assert!(again.is_none(), "a second LOGON was answered {again:?}:\n{}", run.text());
    let not_utf8 = present_message(addr, false, &logon_not_utf8(LOCAL_SUBJECT, PASSWORD_NOT_UTF8));
    assert_eq!(not_utf8, Answer::Dropped, "credentials that are not UTF-8:\n{}", run.text());
    let attempts = [
        ("a wrong password", present(addr, false, &basic(LOCAL_SUBJECT, PASSWORD_WRONG))),
        ("an unknown principal", present(addr, false, &basic(UNKNOWN_PRINCIPAL, PASSWORD_UNKNOWN_PRINCIPAL))),
        ("an oversized password", present(addr, false, &basic(LOCAL_SUBJECT, &oversized_password))),
        ("a wrong password in a 5.0 HELLO", present(addr, true, &basic(LOCAL_SUBJECT, PASSWORD_IN_HELLO))),
    ];
    for (what, a) in &attempts {
        assert!(refused(a), "{what} was answered {a:?}:\n{}", run.text());
    }
    await_exported(&d, "auth_succeeded", 1, &run);
    // Two causes, each the first of its interval and a record of its own: a
    // password that did not verify — the wrong one, the unknown principal's
    // and the one in HELLO, counted after the first (M28) — and an oversized
    // one.
    let first_boot = await_settled(&d, &sec, "auth_failed", 2, &run);
    await_parties(&d, &sec, &run);
    let mut said = run.stop();
    // The wire refused both LOGONs by the path that logs its error: the line
    // the scan reads is the line such an error reaches.
    let wire = String::from_utf8_lossy(&said).matches("refused at the wire").count();
    assert!(
        wire >= 2,
        "{wire} wire refusal(s) were logged, not the two LOGONs':\n{}",
        String::from_utf8_lossy(&said)
    );

    // ── The second boot: bearer tokens ──────────────────────────────────────
    let t = now();
    let accepted = token(&idp, &idp.issuer(), BEARER_SUBJECT, t, t + 600);
    // Mallory's genuine claims, under a signature of her own making.
    let mallory = token(&idp, &idp.issuer(), "v9-mallory", t, t + 600);
    let forged_signature: Vec<u8> = b"v9-forged-signature-8e2c4a6b0d".iter().copied().cycle().take(64).collect();
    let forged = format!(
        "{}.{}",
        mallory.rsplit_once('.').expect("a JWS").0,
        URL_SAFE_NO_PAD.encode(&forged_signature)
    );
    let deactivated = token(&idp, &idp.issuer(), "v9-trudy", t, t + 600);
    idp.deactivate(&deactivated);
    let untrusted = token(&idp, "http://127.0.0.1:9", "v9-eve", t, t + 600);
    let expired = token(&idp, &idp.issuer(), "v9-late", t - 7200, t - 3600);

    let mut run = Run::start(&config, &d.p("data"));
    let addr = run.serving();
    assert_eq!(present(addr, false, &bearer(&accepted)), Answer::Accepted, "{}", run.text());
    let attempts = [
        ("a string that is no token", present(addr, false, &bearer(BEARER_GARBAGE))),
        ("a token with a forged signature", present(addr, false, &bearer(&forged))),
        ("a token its issuer deactivated", present(addr, false, &bearer(&deactivated))),
        ("a token from an untrusted issuer", present(addr, false, &bearer(&untrusted))),
        ("an expired token", present(addr, false, &bearer(&expired))),
        ("an oversized token", present(addr, false, &bearer(&oversized_bearer))),
    ];
    for (what, a) in &attempts {
        assert!(refused(a), "{what} was answered {a:?}:\n{}", run.text());
    }
    await_exported(&d, "auth_succeeded", 2, &run);
    // A new process counts afresh: at least the oversized token and one
    // refused token are records of their own.
    let both_boots = await_settled(&d, &sec, "auth_failed", first_boot + 2, &run);
    await_parties(&d, &sec, &run);
    said.extend(run.stop());

    // ── Everything the runs left behind ─────────────────────────────────────
    let mut raw: Vec<(String, Vec<u8>)> = vec![("the server's output".into(), said)];
    let written = files(&d.0);
    for p in written.iter().filter(|p| **p != secret_file) {
        raw.push((p.display().to_string(), std::fs::read(p).expect("read")));
    }
    for (what, path) in [
        ("the data directory's log", "data/engram.wal"),
        ("the keystore", "keys/keystore"),
        ("the audit chain", "audit/audit.wal"),
        ("the audit subject table", "audit/subjects/00000001.seg"),
        // The server realm's parties, a file of their own (L-1737): what came
        // before a login, the refused logins' sources and claimed principals.
        ("the audit subject table's parties", "audit/parties/00000000.pty"),
        ("the beacons", "beacons/beacons"),
        ("the export", "export/audit.jsonl"),
    ] {
        assert!(written.contains(&d.p(path)), "{what} is not at {path}: {written:#?}");
    }
    // The chain is sealed: its records are read opened, as well as raw. So
    // are the subject table and its parties, and what every party the chain
    // names resolves to in them, which is how the trail reads them.
    let ring = engram_server::audit::open_ring(sec.keys.as_ref().expect("keys"), None).expect("the keystore opens");
    let cipher = KeyRingCipher::existing(Arc::clone(&ring)).expect("the audit key is in it");
    let trail = Trail::open(&d, &cipher).expect("the trail opens under the audit key");
    assert_eq!(
        trail.events.iter().filter(|e| **e == "auth_failed").count(),
        both_boots,
        "the chain does not hold the refused credentials' records the export does: {:?}",
        trail.events
    );
    // A party the table does not resolve is one whose name the scan of the
    // table cannot have read.
    assert!(
        !trail.actors.is_empty() && !trail.parties.is_empty(),
        "the chain names no actor, or no source or claim, for the subject table to resolve"
    );
    assert_eq!(
        trail.unresolved(),
        0,
        "parties the chain names are not in the subject table the scan reads"
    );
    let subjects = vec![
        ("the audit subject table, opened".to_string(), trail.table.clone()),
        ("the audit subject table's parties, opened".to_string(), trail.party_table.clone()),
        (
            "the audit subject table, as the chain's actors resolve in it".to_string(),
            trail.resolved(&trail.actors),
        ),
        (
            "the audit subject table's parties, as the chain's sources and claims resolve in them".to_string(),
            trail.resolved(&trail.parties),
        ),
    ];
    let records = trail.records;
    // Sealed, the data directory is opened under its keys and every value
    // its log holds is read back.
    let (values, logged) = if arm.at_rest {
        opened_values(&d.p("data"), &d.p("opened/data"), &ring)
    } else {
        (Vec::new(), 0)
    };
    // Everything is read: the key table is given back, as a verifier's exit
    // gives it back, so the scans below read its lock file too (on Windows a
    // held lock cannot be read).
    drop(cipher);
    drop(ring);

    let mut markers = vec![
        Marker::secret("the accepted password", PASSWORD_ACCEPTED),
        Marker::secret("the wrong password", PASSWORD_WRONG),
        Marker::secret("the unknown principal's password", PASSWORD_UNKNOWN_PRINCIPAL),
        Marker::secret("the password in HELLO", PASSWORD_IN_HELLO),
        Marker::secret("the password sent again on a session logged on", PASSWORD_ON_A_READY_SESSION),
        Marker::secret("the password that is not UTF-8", PASSWORD_NOT_UTF8),
        Marker::secret("the oversized password", OVERSIZED_PASSWORD_UNIT),
        Marker::secret("the string that is no token", BEARER_GARBAGE),
        Marker::secret("the oversized token", OVERSIZED_BEARER_UNIT),
        Marker::secret("the introspection secret", INTROSPECTION_SECRET),
    ];
    for (name, t) in [
        ("the accepted token", &accepted),
        ("the forged token", &forged),
        ("the deactivated token", &deactivated),
        ("the untrusted issuer's token", &untrusted),
        ("the expired token", &expired),
    ] {
        markers.push(Marker::token(name, t));
    }

    // A marker planted in each form is found in each place.
    let mut planted = vec![
        (d.p("data/v9-control-raw"), format!("before {CONTROL} after").into_bytes()),
        (d.p("data/v9-control-hex"), CONTROL.bytes().map(|b| format!("{b:02X}")).collect::<String>().into_bytes()),
        (d.p("data/v9-control-base64"), STANDARD.encode(format!("x{CONTROL}yz")).into_bytes()),
        (d.p("data/v9-control-base64url"), URL_SAFE_NO_PAD.encode(format!("ab{CONTROL}")).into_bytes()),
        (d.p("data/v9-control-debug"), format!("secret: {:?}", CONTROL.as_bytes()).into_bytes()),
        (d.p("data/v9-control-first"), format!("password={}…", &CONTROL[..FRAGMENT]).into_bytes()),
        (d.p("data/v9-control-last"), format!("password=…{}", &CONTROL[CONTROL.len() - FRAGMENT..]).into_bytes()),
    ];
    for dir in ["keys", "audit", "beacons", "export", "conf"] {
        planted.push((d.p(&format!("{dir}/v9-control")), CONTROL.as_bytes().to_vec()));
    }
    let mut places: Vec<(String, Vec<u8>)> = Vec::new();
    for (p, bytes) in &planted {
        std::fs::write(p, bytes).expect("plant the control");
    }
    for p in files(&d.0).iter().filter(|p| **p != secret_file) {
        places.push((p.display().to_string(), std::fs::read(p).expect("read")));
    }
    let hits = found(&[Marker::secret("the control", CONTROL)], &places);
    for (p, _) in &planted {
        let p = p.display().to_string();
        assert!(
            hits.iter().any(|(_, _, at)| *at == p),
            "the planted control was not found in {p}: {hits:#?}"
        );
    }
    Left {
        raw,
        records,
        subjects,
        values,
        logged,
        markers,
        export: d.p("export/audit.jsonl").display().to_string(),
        data: d.p("data").display().to_string(),
    }
}

#[test]
fn no_credential_reaches_any_log_line() {
    let left = run(PLAIN);
    assert_clean("a log line or a file", &left.markers, &left.everywhere());
    // ── The positive controls ───────────────────────────────────────────────
    // What the server is meant to write, it wrote, and the scan read it.
    assert_found(
        &[
            ("the local subject", left.export.as_str()),
            ("the bearer subject", left.export.as_str()),
            ("the local subject", "the audit subject table, opened"),
            ("the bearer subject", "the audit subject table, opened"),
            ("the unknown principal", "the audit subject table's parties, opened"),
            ("the scratch directory's name", "the server's output"),
            ("the scratch directory's name", "audit record "),
            ("the property the accepted session wrote", left.data.as_str()),
        ],
        &CONTROLS,
        &left.everywhere(),
    );
}

/// The run with the data directory sealed at rest, made once for the three
/// tests that read what it left.
static SEALED_RUN: LazyLock<Left> = LazyLock::new(|| run(SEALED));

/// The sealed run's files hold nothing, in any form the scan matches, of
/// the property the accepted session wrote: only the opened values hold it,
/// so what the walk of the values finds no scan of the files could.
fn assert_sealed_on_disk(left: &Left) {
    let property = [Marker::new("the property the accepted session wrote", STORE_CONTROL.as_bytes())];
    let on_disk = found(&property, &left.raw);
    assert!(
        on_disk.is_empty(),
        "the sealed data directory holds a value as written, so its opened values prove nothing its files \
         did not: {on_disk:#?}"
    );
}

#[test]
fn no_credential_reaches_the_data_directory_even_when_decrypted() {
    let left = &*SEALED_RUN;
    assert_clean("a log line, a file or a value opened under the keys", &left.markers, &left.everywhere());
    assert_sealed_on_disk(left);
    assert_found(
        &[
            ("the local subject", "the audit subject table, opened"),
            ("the bearer subject", "the audit subject table, opened"),
            ("the scratch directory's name", "the server's output"),
            ("the scratch directory's name", "audit record "),
            ("the property the accepted session wrote", "the store's value "),
        ],
        &CONTROLS,
        &left.everywhere(),
    );
}

#[test]
fn no_credential_reaches_a_sealed_store_value() {
    let left = &*SEALED_RUN;
    // Every value the log holds was opened: the session's write, the
    // catalogue's and the server's own rows.
    assert!(
        left.logged > 0 && left.values.len() == left.logged,
        "{} of the log's {} values were opened",
        left.values.len(),
        left.logged
    );
    let values: Vec<&(String, Vec<u8>)> = left.values.iter().collect();
    assert_clean("a value the sealed store holds", &left.markers, &values);
    // The walk reads what the store was given, opened, which the files do not
    // hold: a credential the store sealed is found here, and only here.
    assert_found(&[("the property the accepted session wrote", "the store's value ")], &CONTROLS, &values);
    assert_sealed_on_disk(left);
}

#[test]
fn the_audit_subject_table_holds_no_credential_when_opened() {
    let left = &*SEALED_RUN;
    let table: Vec<&(String, Vec<u8>)> = left.subjects.iter().collect();
    assert_clean("the audit subject table", &left.markers, &table);
    // The table holds who logged on, opened and as the chain's actors resolve
    // in it, and its parties the principal a refused login claimed, opened
    // and as the chain's claims resolve in them ...
    for place in [
        "the audit subject table, opened",
        "the audit subject table, as the chain's actors resolve in it",
    ] {
        assert_found(&[("the local subject", place), ("the bearer subject", place)], &CONTROLS, &table);
    }
    for place in [
        "the audit subject table's parties, opened",
        "the audit subject table's parties, as the chain's sources and claims resolve in them",
    ] {
        assert_found(&[("the unknown principal", place)], &CONTROLS, &table);
    }
    // ... and, the export naming pseudonyms only, nothing else readable names
    // the subject a token logged on: the opened table is the one place such a
    // subject is written readably, so it is the one place a credential taken
    // for a subject could be read. (The local account's subject is named by
    // the configuration, and by the boot's line on its verifier.)
    let named = found(&[Marker::new("the bearer subject", BEARER_SUBJECT.as_bytes())], &left.raw);
    assert!(
        named.is_empty(),
        "the premise: no file and no line of the sealed run names the bearer subject: {named:#?}"
    );
}

/// A reader that yields its bytes, then fails.
struct Failing(std::io::Cursor<Vec<u8>>);

impl Read for Failing {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        match self.0.read(buf)? {
            0 => Err(std::io::Error::other("the pipe broke")),
            n => Ok(n),
        }
    }
}

#[test]
fn the_capture_keeps_every_byte_the_server_prints() {
    // A line that is not UTF-8 — the head of a dumped LOGON frame — then what
    // the server printed after it, the last line unended.
    let printed = b"[engram-server] listening on bolt://127.0.0.1:1\n\xB1\x6A\xA3 frame\nprinted after it\nunended".to_vec();
    let (tx, rx) = channel();
    capture(&printed[..], &tx);
    drop(tx);
    let got: Vec<Said> = rx.iter().collect();
    let kept: Vec<u8> = got.iter().flat_map(|l| l.clone().expect("no read failed")).collect();
    assert!(
        kept == printed,
        "the capture kept {:?} of {:?}",
        String::from_utf8_lossy(&kept),
        String::from_utf8_lossy(&printed)
    );

    // A read that fails says so, after what it read before it failed.
    let (tx, rx) = channel();
    capture(Failing(std::io::Cursor::new(b"a line\npart".to_vec())), &tx);
    drop(tx);
    let got: Vec<Said> = rx.iter().collect();
    assert_eq!(
        got,
        vec![Ok(b"a line\n".to_vec()), Ok(b"part".to_vec()), Err("the pipe broke".to_string())]
    );
}

#[test]
fn a_record_the_export_repeats_is_counted_once() {
    // A kill between the export's write and its cursor's leaves the cursor
    // behind the batch, and the next boot exports the batch again.
    let line = |seq: u64, event: &str| {
        format!("{{\"seq\":{seq},\"hash\":\"00\",\"at_ms\":1,\"class\":\"auth\",\"event\":\"{event}\",\"realm\":0}}")
    };
    let text = [
        line(1, "auth_failed"),
        line(2, "auth_succeeded"),
        line(3, "auth_failed"),
        line(3, "auth_failed"),
        // A line the exporter is still writing.
        "{\"seq\":4,\"ha".to_string(),
    ]
    .join("\n");
    assert_eq!(exported(&text, "auth_failed"), 2, "each record counts once:\n{text}");
    assert_eq!(exported(&text, "auth_succeeded"), 1, "each record counts once:\n{text}");
}
