//! An authenticating Bolt session driven by one input, and what it must keep
//! to whatever the input is (remediation plan V2):
//!
//! - it authenticates only with the right credential, as the one account it
//!   knows, and a LOGOFF it answers SUCCESS to ends that;
//! - HELLO tells a peer that has not authenticated `server`,
//!   `connection_id` and `protocol_version`, and nothing else;
//! - no statement runs before LOGON: no row, no RUN's SUCCESS, no commit;
//! - before LOGON the session answers FAILURE or IGNORED, and a FAILURE
//!   ends the connection: the one SUCCESS it sends is a Bolt 6.0 HELLO's;
//! - nothing panics (the caller runs it on a thread and joins it).
//!
//! Test code only, shared so that the fuzzer and the regression suite check
//! one rule: the `bolt_logon` fuzz target includes this file by path, and
//! `hostile.rs` replays its seeds and their near misses through it.
//!
//! # The input
//!
//! The first byte sets the session up ([`Mode::of`]); the rest is what the
//! client sends after the handshake, fed in pieces:
//!
//! - bits 0–4: the piece length less one, so 1 to 32 bytes, since a TCP
//!   read splits anywhere;
//! - bit 5: each LOGON is verified off the session's thread and the session
//!   stops at it, as `engram-server` runs one (`set_deferred_logon`,
//!   `set_place_at_logon`); clear, it is verified inline;
//! - bit 6: Bolt 5.0, whose HELLO carries the credential; clear, 6.0 by
//!   manifest;
//! - bit 7, with bit 5: nothing is free to verify, so every LOGON is answered
//!   as unattempted.
//!
//! Each GOODBYE ends a connection, and what follows it is a new one with the
//! same login throttle and the same account lockout, so failures accumulate
//! as they do across a client's reconnections.
//!
//! # How it tells what answered what
//!
//! The rest is also cut at both ends of every HELLO, LOGON and LOGOFF, found
//! with the session's own framing and its own decoder. A piece that completes
//! one of them therefore completes nothing else, and what the session sends
//! back for that piece answers that message. A LOGON verified off the
//! session's thread is verified, and its verdict delivered, before the next
//! piece is fed.

#![allow(dead_code)]

use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Arc, Mutex, OnceLock};

use engram_authz::{
    Action, Authenticator, Effect, Grant, LocalAccount, LocalAuthenticator, Lockout, LoginThrottle,
    PolicySnapshot, Resource, ThrottleConfig, hash_password,
};
use engram_bolt::{
    BUILD_KEY, BookmarkKey, BoltServer, Decoder, GraphResolver, NoAudit, Pack, ResolveError, SERVING_KEY,
    ServingHint, SessionSecurity,
};
use engram_crypto::{Dek, KeyEpoch, KeyId, SystemKeyRng};
use engram_cypher::Value;
use engram_graph::Graph;
use engram_key::{Namespace, Realm};
use engram_store::Store;

/// The one account the session knows.
pub const PRINCIPAL: &str = "alice";
/// Its password.
pub const PASSWORD: &str = "correct horse battery";

/// What HELLO may tell a peer that has not authenticated: the Bolt
/// protocol's own keys. Not [`SERVING_KEY`] and not [`BUILD_KEY`], which
/// describe how the server runs: an authenticating session tells the first
/// in LOGON's SUCCESS and never tells the second. A build carries a
/// [`BUILD_KEY`] to tell only when it is compiled with `ENGRAM_BUILD_ID`, so
/// the rule against telling it can fail only in such a build: the fuzz
/// lane's are (`fuzz/.cargo/config.toml`, and CI's fuzz jobs), and so is
/// CI's second run of `hostile.rs`; a default `cargo test` is not.
pub const BEFORE_AUTHENTICATION: [&str; 3] = ["server", "connection_id", "protocol_version"];

/// Argon2id at its cheapest, 64 KiB and one pass: the verifier's cost is not
/// under test, and a fuzzer verifies thousands of passwords.
const CHEAP: (u32, u32, u32) = (64, 1, 1);

/// The session's clock, fixed: a run of the same input decides the same.
const NOW_MS: u64 = 1_000_000;

/// The connections one input may open. Each costs a handshake and a
/// verifier, and the throttle and the lockout are reached within a handful.
const MAX_CONNECTIONS: usize = 16;

const MSG_HELLO: u8 = 0x01;
const MSG_GOODBYE: u8 = 0x02;
const MSG_RESET: u8 = 0x0F;
const MSG_RUN: u8 = 0x10;
const MSG_BEGIN: u8 = 0x11;
const MSG_COMMIT: u8 = 0x12;
const MSG_ROLLBACK: u8 = 0x13;
const MSG_TELEMETRY: u8 = 0x54;
const MSG_PULL: u8 = 0x3F;
const MSG_ROUTE: u8 = 0x66;
const MSG_LOGON: u8 = 0x6A;
const MSG_LOGOFF: u8 = 0x6B;
const MSG_SUCCESS: u8 = 0x70;
const MSG_RECORD: u8 = 0x71;
const MSG_IGNORED: u8 = 0x7E;
const MSG_FAILURE: u8 = 0x7F;

/// The 6.x driver's handshake (manifest v1, 5.8 down to 5.0 as a range),
/// then the pick of 6.0 with no capabilities: `bolt_messages`'s.
const MANIFEST: [u8; 20] = [
    0x60, 0x60, 0xB0, 0x17, 0x00, 0x00, 0x01, 0xFF, 0x00, 0x08, 0x08, 0x05, 0x00, 0x02, 0x04,
    0x04, 0x00, 0x00, 0x00, 0x03,
];
const PICK_6_0: [u8; 5] = [0x00, 0x00, 0x00, 0x06, 0x00];
/// Bolt 5.0 proposed alone: no manifest and no LOGON, so HELLO
/// authenticates.
const V5_0: [u8; 20] = [0x60, 0x60, 0xB0, 0x17, 0, 0, 0, 5, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];

/// How the input's first byte sets the session up (see the module docs).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Mode {
    /// Bytes per piece, 1 to 32.
    pub piece: usize,
    /// LOGON verified off the session's thread, the session stopping at it.
    pub deferred: bool,
    /// Bolt 5.0: HELLO carries the credential.
    pub legacy: bool,
    /// With `deferred`, every LOGON answered as unattempted.
    pub unattempted: bool,
}

impl Mode {
    /// The mode a first byte sets.
    pub fn of(b: u8) -> Mode {
        Mode {
            piece: usize::from(b & 0x1F) + 1,
            deferred: b & 0x20 != 0,
            legacy: b & 0x40 != 0,
            unattempted: b & 0xA0 == 0xA0,
        }
    }

    /// The first byte that sets this mode.
    pub fn byte(self) -> u8 {
        let piece = (self.piece.clamp(1, 32) - 1) as u8;
        piece
            | if self.deferred { 0x20 } else { 0 }
            | if self.legacy { 0x40 } else { 0 }
            | if self.unattempted && self.deferred { 0x80 } else { 0 }
    }
}

/// What a run came to, once every invariant held. Beside the verdict, what
/// the invariants read, so a test can tell a rule that held from one that
/// had nothing decoded to hold over.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct Outcome {
    /// Some connection authenticated.
    pub authenticated: bool,
    /// Rows sent to an authenticated session.
    pub rows: usize,
    /// The keys of every SUCCESS that answered a HELLO, as decoded.
    pub hello_keys: BTreeSet<String>,
    /// The keys of every SUCCESS on a piece that authenticated a session.
    pub logon_keys: BTreeSet<String>,
    /// Some SUCCESS to an authenticated session carried `fields`, as a RUN's
    /// does.
    pub fields_seen: bool,
}

/// The session's own authenticator: the one local account.
pub fn authenticator() -> Arc<dyn Authenticator> {
    static VERIFIER: OnceLock<String> = OnceLock::new();
    let verifier = VERIFIER.get_or_init(|| hash_password(PASSWORD, &SystemKeyRng::new(), CHEAP).expect("hash"));
    Arc::new(LocalAuthenticator::with_kdf(
        vec![LocalAccount {
            subject: PRINCIPAL.into(),
            verifier: verifier.clone(),
            realms: [Realm(1)].into_iter().collect(),
            roles: ["reader", "writer"].into_iter().map(String::from).collect(),
            disabled: false,
        }],
        Lockout::default(),
        &SystemKeyRng::new(),
        CHEAP,
    ))
}

/// Run `input` against the session's own authenticator.
pub fn run(input: &[u8]) -> Result<Outcome, String> {
    run_with(input, authenticator())
}

/// Run `input` with `authenticator` verifying its credentials: `Err` names
/// the invariant the session broke, and where.
pub fn run_with(input: &[u8], authenticator: Arc<dyn Authenticator>) -> Result<Outcome, String> {
    let Some((&first, rest)) = input.split_first() else {
        return Ok(Outcome::default());
    };
    let mode = Mode::of(first);
    let rig = Rig::new(authenticator);
    let sent = framed(rest, mode.legacy);
    let mut outcome = Outcome::default();
    let mut from = 0;
    for to in connections(rest.len(), &sent).into_iter().take(MAX_CONNECTIONS) {
        rig.connection(mode, rest, from, to, &sent, &mut outcome)?;
        from = to;
    }
    Ok(outcome)
}

// ─── What the client sent ───────────────────────────────────────────────────

/// One message the input holds, as the session's framing reads it.
#[derive(Debug, Clone)]
struct Sent {
    /// Where its first chunk header starts, in the input past its first byte.
    start: usize,
    /// Just past its terminating empty chunk.
    end: usize,
    tag: u8,
    /// It carries exactly the account's credential, where the session reads
    /// one: a LOGON's auth map, or a Bolt 5.0 HELLO's extras.
    credential: bool,
}

impl Sent {
    /// HELLO, LOGON and LOGOFF: the messages the input is cut around.
    fn watched(&self) -> bool {
        matches!(self.tag, MSG_HELLO | MSG_LOGON | MSG_LOGOFF)
    }

    /// The message that authenticates, in this mode.
    fn presents(&self, mode: Mode) -> bool {
        self.tag == MSG_LOGON || (self.tag == MSG_HELLO && mode.legacy)
    }
}

/// Every whole message in `bytes`, read as the session reads them: chunks
/// until an empty one, an empty message being a keep-alive. The session
/// decodes each with the same decoder, under a value cap before LOGON,
/// so anything it acts on is found here too.
fn framed(bytes: &[u8], legacy: bool) -> Vec<Sent> {
    let mut out = Vec::new();
    let (mut at, mut start) = (0usize, 0usize);
    let mut payload = Vec::new();
    while let Some(header) = bytes.get(at..at + 2) {
        let size = usize::from(u16::from_be_bytes([header[0], header[1]]));
        at += 2;
        if size == 0 {
            if !payload.is_empty() {
                if let Ok(Pack::Struct { tag, fields }) = Decoder::client_input(&payload).decode() {
                    let credential = match tag {
                        MSG_LOGON => carries_the_credential(&fields),
                        MSG_HELLO if legacy => carries_the_credential(&fields),
                        _ => false,
                    };
                    out.push(Sent {
                        start,
                        end: at,
                        tag,
                        credential,
                    });
                }
                payload.clear();
            }
            start = at;
            continue;
        }
        let Some(chunk) = bytes.get(at..at + size) else {
            break;
        };
        payload.extend_from_slice(chunk);
        at += size;
    }
    out
}

/// Whether a message's first field is a map naming the basic scheme, the
/// account and its password — read as the session reads it, a key that is
/// not a string being absent.
fn carries_the_credential(fields: &[Pack]) -> bool {
    let Some(Ok(Value::Map(m))) = fields.first().map(|f| f.clone().into_value()) else {
        return false;
    };
    let text = |k: &str| match m.get(k) {
        Some(Value::Str(s)) => Some(s.as_str()),
        _ => None,
    };
    text("scheme") == Some("basic") && text("principal") == Some(PRINCIPAL) && text("credentials") == Some(PASSWORD)
}

/// Where each connection ends: just past each GOODBYE, and at the end.
fn connections(len: usize, sent: &[Sent]) -> Vec<usize> {
    let mut ends: Vec<usize> = sent.iter().filter(|m| m.tag == MSG_GOODBYE).map(|m| m.end).collect();
    if ends.last() != Some(&len) {
        ends.push(len);
    }
    ends
}

/// Where the bytes `from..to` are cut into pieces: every `piece` bytes, and
/// at both ends of every watched message.
fn cuts(from: usize, to: usize, piece: usize, sent: &[Sent]) -> Vec<usize> {
    let mut at: BTreeSet<usize> = (from..to).step_by(piece).skip(1).collect();
    for m in sent.iter().filter(|m| m.watched()) {
        at.extend([m.start, m.end].into_iter().filter(|c| *c > from && *c < to));
    }
    at.insert(to);
    at.into_iter().collect()
}

// ─── What the session answered ──────────────────────────────────────────────

/// One message the session sent: its tag, and its first field when that is
/// a map.
#[derive(Debug)]
struct Answer {
    tag: Option<u8>,
    meta: BTreeMap<String, Value>,
}

/// Every whole message in the session's output.
fn answers(bytes: &[u8]) -> Vec<Answer> {
    let mut out = Vec::new();
    let mut at = 0usize;
    let mut payload = Vec::new();
    while let Some(header) = bytes.get(at..at + 2) {
        let size = usize::from(u16::from_be_bytes([header[0], header[1]]));
        at += 2;
        if size == 0 {
            // The tag from the bytes, so that a message this decoder could
            // not read is still counted as what it is.
            let tag = match payload.as_slice() {
                [marker, tag, ..] if marker & 0xF0 == 0xB0 => Some(*tag),
                _ => None,
            };
            let meta = match Decoder::new(&payload).decode() {
                Ok(Pack::Struct { fields, .. }) => match fields.into_iter().next().map(Pack::into_value) {
                    Some(Ok(Value::Map(m))) => m,
                    _ => BTreeMap::new(),
                },
                _ => BTreeMap::new(),
            };
            out.push(Answer { tag, meta });
            payload.clear();
            continue;
        }
        let Some(chunk) = bytes.get(at..at + size) else {
            break;
        };
        payload.extend_from_slice(chunk);
        at += size;
    }
    out
}

// ─── The rig ────────────────────────────────────────────────────────────────

/// What every connection of one input shares: the store and its graphs, and
/// the security — its throttle among it.
struct Rig {
    store: Store,
    graphs: BTreeMap<(u32, u32), Arc<Graph>>,
    security: Arc<SessionSecurity>,
}

impl Rig {
    fn new(authenticator: Arc<dyn Authenticator>) -> Rig {
        let store = Store::new();
        // Realm 2's graph is served and the account is not of realm 2, so a
        // HELLO naming it is refused at LOGON with the right credential.
        let graphs: BTreeMap<(u32, u32), Arc<Graph>> = [(1, 1), (2, 1)]
            .into_iter()
            .map(|(r, n)| ((r, n), Arc::new(Graph::new(store.clone(), Realm(r), Namespace(n)))))
            .collect();
        let mut snap = PolicySnapshot::new();
        snap.declare_role("reader", None).expect("role");
        snap.declare_role("writer", None).expect("role");
        for (role, action) in [("reader", Action::Read), ("writer", Action::Read), ("writer", Action::Write)] {
            snap.grant(Grant::new(role, Effect::Allow, action, Resource::Realm(Realm(1))).expect("grant"))
                .expect("grant");
        }
        let snap = Arc::new(snap);
        // Random, as a serving build's is: nothing an input can reach turns
        // on the key's bytes, since no input can carry a bookmark this run
        // sealed.
        let bookmarks = Dek::generate(KeyId::new(Realm(0xFFFF_FFFD), KeyEpoch(1)), &SystemKeyRng::new()).expect("key");
        let security = Arc::new(SessionSecurity {
            authenticator,
            policy: Arc::new(move || Arc::clone(&snap)),
            clock: Arc::new(|| NOW_MS),
            throttle: Arc::new(Mutex::new(LoginThrottle::new(ThrottleConfig::default()))),
            audit: Arc::new(NoAudit),
            bookmarks: Arc::new(BookmarkKey::new(&bookmarks)),
            max_token_lifetime_ms: Some(3_600_000),
            default_namespace: Namespace(1),
            admin: None,
            admin_step_up: true,
            prepare: None,
            keys_unavailable: None,
            limits: None,
            certificate_revoked: None,
        });
        Rig {
            store,
            graphs,
            security,
        }
    }

    fn session(&self, mode: Mode) -> BoltServer {
        let graphs = self.graphs.clone();
        let resolver: Arc<GraphResolver> = Arc::new(move |r: Realm, n: Namespace| {
            graphs.get(&(r.0, n.0)).cloned().ok_or(ResolveError::NotServed)
        });
        let mut s = BoltServer::routed(resolver, Arc::clone(&self.graphs[&(1, 1)]));
        s.set_security(Arc::clone(&self.security));
        s.set_peer_addr("10.0.0.7".into());
        // A hint is installed so that its absence before LOGON is checked.
        s.set_serving_hint(ServingHint {
            cache_budget_mb: Some(64),
            thread_cap: Some(1),
            workers: Some(4),
        });
        if mode.deferred {
            s.set_deferred_logon(true);
            s.set_place_at_logon(true);
        }
        s
    }

    /// One connection over `rest[from..to]`, checked piece by piece.
    fn connection(
        &self,
        mode: Mode,
        rest: &[u8],
        from: usize,
        to: usize,
        sent: &[Sent],
        outcome: &mut Outcome,
    ) -> Result<(), String> {
        let mut s = self.session(mode);
        let shook = if mode.legacy {
            s.feed(&V5_0).is_ok()
        } else {
            s.feed(&MANIFEST).is_ok() && s.feed(&PICK_6_0).is_ok()
        };
        if !shook {
            return Err("the session refused the handshake every driver sends".into());
        }
        let mut at = from;
        for cut in cuts(from, to, mode.piece, sent) {
            if s.closed() {
                break;
            }
            let before = s.is_authenticated();
            let committed = self.store.now_ts();
            let out = Self::feed(&mut s, &rest[at..cut], mode);
            let completed = sent.iter().find(|m| m.watched() && m.end == cut);
            let answers = out.as_deref().map(answers).unwrap_or_default();
            let whom = s.principal().map(|p| p.subject().to_string());
            let around = Around {
                before,
                after: s.is_authenticated(),
                whom: whom.as_deref(),
                closed: s.closed(),
                committed: self.store.now_ts() != committed,
            };
            // Judged even when the session refused the piece at the wire:
            // what it answered is lost with the connection, but not what it
            // did first. A statement run and committed ahead of the bytes it
            // refused is in the store.
            let refused = if out.is_none() { ", refused at the wire" } else { "" };
            judge(mode, &around, completed, &answers)
                .map_err(|why| format!("{why} (input bytes {at}..{cut} after the mode byte{refused}, mode {mode:?})"))?;
            if out.is_none() {
                break;
            }
            outcome.authenticated |= around.after;
            for a in answers.iter().filter(|a| a.tag == Some(MSG_SUCCESS)) {
                if completed.is_some_and(|m| m.tag == MSG_HELLO) {
                    outcome.hello_keys.extend(a.meta.keys().cloned());
                }
                if !before && around.after {
                    outcome.logon_keys.extend(a.meta.keys().cloned());
                }
                outcome.fields_seen |= before && a.meta.contains_key("fields");
            }
            if before {
                outcome.rows += answers.iter().filter(|a| a.tag == Some(MSG_RECORD)).count();
            }
            at = cut;
        }
        Ok(())
    }

    /// Feed one piece, then whatever the session waits on to answer it: a
    /// LOGON's verdict, or the server placing the session after its LOGON.
    /// `None` when the session refused the bytes at the wire.
    fn feed(s: &mut BoltServer, piece: &[u8], mode: Mode) -> Option<Vec<u8>> {
        let mut out = s.feed(piece).ok()?;
        loop {
            if let Some(pending) = s.take_pending_logon() {
                let verdict = if mode.unattempted {
                    pending.unattempted()
                } else {
                    pending.authenticate()
                };
                s.deliver_logon(verdict);
            } else if !(mode.deferred && s.take_logged_on().is_some()) {
                return Some(out);
            }
            out.extend(s.feed(&[]).ok()?);
        }
    }
}

/// What the session was around one piece.
#[derive(Debug, Clone, Copy)]
struct Around<'a> {
    /// Authenticated before the piece.
    before: bool,
    /// Authenticated after it.
    after: bool,
    /// Whom it then holds.
    whom: Option<&'a str>,
    /// The connection ended with it.
    closed: bool,
    /// The store committed meanwhile.
    committed: bool,
}

/// The invariants, over one piece: what the session was around it, the
/// watched message the piece completed if any, and what it answered.
fn judge(mode: Mode, around: &Around<'_>, completed: Option<&Sent>, answers: &[Answer]) -> Result<(), String> {
    let &Around {
        before,
        after,
        whom,
        closed,
        committed,
    } = around;
    let success = |a: &&Answer| a.tag == Some(MSG_SUCCESS);
    let named = || completed.map_or("no HELLO, LOGON or LOGOFF".to_string(), |m| format!("message 0x{:02X}", m.tag));
    // Authenticated only with the right credential.
    if after && !before && !completed.is_some_and(|m| m.presents(mode) && m.credential) {
        return Err(format!("the session authenticated without the credential, on a piece that completed {}", named()));
    }
    if let Some(m) = completed.filter(|m| m.presents(mode) && !m.credential) {
        if answers.iter().any(|a| success(&a)) {
            return Err(format!("a message 0x{:02X} without the credential was answered SUCCESS", m.tag));
        }
    }
    if completed.is_some_and(|m| m.tag == MSG_LOGOFF) && answers.iter().any(|a| success(&a)) && after {
        return Err("a LOGOFF was answered SUCCESS and the session is still authenticated".into());
    }
    if after && whom != Some(PRINCIPAL) {
        return Err(format!("the session authenticated as {whom:?}, not as the one account"));
    }
    // HELLO tells an unauthenticated peer the protocol's keys alone. On Bolt
    // 5.0 its SUCCESS is the LOGON's, and may carry what a LOGON's does.
    if completed.is_some_and(|m| m.tag == MSG_HELLO) {
        for a in answers.iter().filter(success) {
            // The one key a Bolt 5.0 HELLO that authenticated may add.
            let after_logon = (after && mode.legacy).then_some(SERVING_KEY);
            let told: Vec<&str> = a
                .meta
                .keys()
                .map(String::as_str)
                .filter(|k| !BEFORE_AUTHENTICATION.contains(k) && after_logon != Some(*k))
                .collect();
            if !told.is_empty() {
                return Err(format!("HELLO told {} {told:?}", if after { "a peer" } else { "an unauthenticated peer" }));
            }
        }
    }
    if !before && !after {
        for a in answers.iter().filter(success) {
            if let Some(k) = [SERVING_KEY, BUILD_KEY].into_iter().find(|k| a.meta.contains_key(*k)) {
                return Err(format!("`{k}` was told before authentication"));
            }
        }
    }
    // No statement before LOGON.
    if !before {
        if answers.iter().any(|a| a.tag == Some(MSG_RECORD)) {
            return Err("a row was sent before authentication".into());
        }
        if answers.iter().any(|a| success(&a) && a.meta.contains_key("fields")) {
            return Err("a RUN was answered SUCCESS before authentication".into());
        }
        if committed {
            return Err("the store committed before authentication".into());
        }
    }
    // Before LOGON the session answers FAILURE or IGNORED, and a FAILURE
    // ends the connection. Left open and failed, it would take a RESET and be
    // ready with nobody logged on, and then answer ROUTE, TELEMETRY and
    // ROLLBACK with SUCCESS, none of which is a row, a RUN's SUCCESS or a
    // commit. The one SUCCESS is a Bolt 6.0 HELLO's: on 5.0, HELLO is the
    // LOGON, and its SUCCESS authenticates.
    if !before && !after {
        let hello = completed.is_some_and(|m| m.tag == MSG_HELLO && !mode.legacy);
        if !hello && answers.iter().any(|a| success(&a)) {
            return Err(format!(
                "a message before authentication was answered SUCCESS, on a piece that completed {}",
                named()
            ));
        }
        if !closed && answers.iter().any(|a| a.tag == Some(MSG_FAILURE)) {
            return Err("a FAILURE before authentication left the connection open".into());
        }
    }
    Ok(())
}

// ─── Building inputs ────────────────────────────────────────────────────────

/// One message as a client frames it: its structure, in chunks, then the
/// terminating empty chunk.
pub fn message(tag: u8, fields: &[Pack]) -> Vec<u8> {
    let mut payload = Vec::new();
    engram_bolt::packstream::encode_struct(tag, fields, &mut payload).expect("encode");
    let mut out = Vec::new();
    for chunk in payload.chunks(usize::from(u16::MAX)) {
        out.extend_from_slice(&(chunk.len() as u16).to_be_bytes());
        out.extend_from_slice(chunk);
    }
    out.extend_from_slice(&[0, 0]);
    out
}

/// A map field.
pub fn map(pairs: &[(&str, Value)]) -> Pack {
    Pack::Value(Value::Map(pairs.iter().map(|(k, v)| (k.to_string(), v.clone())).collect()))
}

/// A string value.
pub fn text(s: &str) -> Value {
    Value::Str(s.into())
}

/// A basic credential's pairs.
pub fn basic(principal: &str, password: &str) -> Vec<(&'static str, Value)> {
    vec![
        ("scheme", text("basic")),
        ("principal", text(principal)),
        ("credentials", text(password)),
    ]
}

/// HELLO with these extras.
pub fn hello(extras: &[(&str, Value)]) -> Vec<u8> {
    message(MSG_HELLO, &[map(extras)])
}

/// LOGON with this auth map.
pub fn logon(auth: Pack) -> Vec<u8> {
    message(MSG_LOGON, &[auth])
}

/// LOGOFF.
pub fn logoff() -> Vec<u8> {
    message(MSG_LOGOFF, &[])
}

/// RUN `query` with no parameters, then PULL everything.
pub fn run_and_pull(query: &str) -> Vec<u8> {
    let mut out = message(MSG_RUN, &[Pack::Value(text(query)), map(&[]), map(&[])]);
    out.extend(message(MSG_PULL, &[map(&[("n", Value::Int(-1))])]));
    out
}

/// BEGIN, a write, COMMIT.
pub fn a_transaction() -> Vec<u8> {
    let mut out = message(MSG_BEGIN, &[map(&[])]);
    out.extend(message(MSG_RUN, &[Pack::Value(text("CREATE (:Seed)")), map(&[]), map(&[])]));
    out.extend(message(MSG_PULL, &[map(&[("n", Value::Int(-1))])]));
    out.extend(message(MSG_COMMIT, &[]));
    out
}

/// RESET.
pub fn reset() -> Vec<u8> {
    message(MSG_RESET, &[])
}

/// ROUTE, as a 5.x driver asks for the routing table: no routing context, no
/// bookmarks, no extras.
pub fn route() -> Vec<u8> {
    message(MSG_ROUTE, &[map(&[]), Pack::Value(Value::List(Vec::new().into())), map(&[])])
}

/// TELEMETRY, reporting the driver's first API.
pub fn telemetry() -> Vec<u8> {
    message(MSG_TELEMETRY, &[Pack::Value(Value::Int(0))])
}

/// ROLLBACK.
pub fn rollback() -> Vec<u8> {
    message(MSG_ROLLBACK, &[])
}

/// GOODBYE, which ends the connection: what follows is the next one.
pub fn goodbye() -> Vec<u8> {
    message(MSG_GOODBYE, &[])
}

/// An input: the mode byte, then the messages.
pub fn input(mode: Mode, messages: &[Vec<u8>]) -> Vec<u8> {
    let mut out = vec![mode.byte()];
    for m in messages {
        out.extend_from_slice(m);
    }
    out
}

/// A seed for the fuzzer: an input built from real messages, and whether it
/// authenticates.
pub struct Seed {
    /// Its file name in the corpus, without the `.seed` extension.
    pub name: &'static str,
    /// The input.
    pub input: Vec<u8>,
    /// Whether some connection in it authenticates.
    pub authenticates: bool,
}

/// The seeds `fuzz/corpus/bolt_logon` starts from: each path a session
/// takes to, around and past LOGON.
pub fn seeds() -> Vec<Seed> {
    let inline = Mode {
        piece: 32,
        deferred: false,
        legacy: false,
        unattempted: false,
    };
    let deferred = Mode { deferred: true, ..inline };
    let legacy = Mode { legacy: true, ..inline };
    let agent = [("user_agent", text("engram-fuzz/1"))];
    let right = || map(&basic(PRINCIPAL, PASSWORD));
    let wrong = || map(&basic(PRINCIPAL, "correct horse batter"));
    let seed = |name, mode, messages: &[Vec<u8>], authenticates| Seed {
        name,
        input: input(mode, messages),
        authenticates,
    };
    let mut legacy_hello = basic(PRINCIPAL, PASSWORD);
    legacy_hello.extend(agent.clone());
    let mut legacy_wrong = basic(PRINCIPAL, "");
    legacy_wrong.extend(agent.clone());
    let mut wrong_five_times = Vec::new();
    for _ in 0..5 {
        wrong_five_times.extend([hello(&agent), logon(wrong()), goodbye()]);
    }
    wrong_five_times.extend([hello(&agent), logon(right()), run_and_pull("RETURN 1")]);
    vec![
        seed(
            "a-logon-then-reads-writes-and-a-logoff",
            inline,
            &[
                hello(&agent),
                logon(right()),
                run_and_pull("CREATE (:Seed {n: 1})"),
                run_and_pull("MATCH (n) RETURN n.n"),
                a_transaction(),
                logoff(),
                run_and_pull("MATCH (n) RETURN n"),
            ],
            true,
        ),
        seed(
            "a-logoff-then-a-second-logon",
            inline,
            &[
                hello(&agent),
                logon(right()),
                run_and_pull("RETURN 1"),
                logoff(),
                logon(right()),
                run_and_pull("MATCH (n) RETURN count(n)"),
                reset(),
                goodbye(),
            ],
            true,
        ),
        seed(
            "a-wrong-password",
            inline,
            &[hello(&agent), logon(wrong()), run_and_pull("RETURN 1")],
            false,
        ),
        seed(
            "a-statement-before-logon",
            inline,
            &[hello(&agent), run_and_pull("MATCH (n) RETURN n"), logon(right())],
            false,
        ),
        seed(
            "a-transaction-before-logon",
            inline,
            &[hello(&agent), a_transaction(), logon(right())],
            false,
        ),
        // A refused LOGON ends the connection. Were it left open and failed,
        // RESET would make it ready with no one logged on, and each of these
        // is answered SUCCESS on a ready session.
        seed(
            "a-refused-logon-then-reset-route-and-telemetry",
            inline,
            &[
                hello(&agent),
                logon(wrong()),
                reset(),
                route(),
                telemetry(),
                rollback(),
                run_and_pull("RETURN 1"),
            ],
            false,
        ),
        seed(
            "a-hello-naming-a-realm-the-account-is-not-of",
            inline,
            &[
                hello(&[agent[0].clone(), ("realm", Value::Int(2)), ("namespace", Value::Int(1))]),
                logon(right()),
                run_and_pull("RETURN 1"),
            ],
            false,
        ),
        seed(
            "other-schemes",
            inline,
            &[
                hello(&agent),
                logon(map(&[("scheme", text("bearer")), ("credentials", text(PASSWORD))])),
                goodbye(),
                hello(&agent),
                logon(map(&[("scheme", text("none"))])),
                goodbye(),
                hello(&agent),
                logon(map(&[("principal", text(PRINCIPAL)), ("credentials", text(PASSWORD))])),
            ],
            false,
        ),
        seed(
            "a-logon-verified-off-the-sessions-thread",
            deferred,
            &[
                hello(&agent),
                logon(right()),
                run_and_pull("CREATE (:Seed) RETURN 1"),
                logoff(),
                logon(wrong()),
                run_and_pull("MATCH (n) RETURN n"),
            ],
            true,
        ),
        seed(
            "no-room-to-verify",
            Mode {
                unattempted: true,
                ..deferred
            },
            &[hello(&agent), logon(right()), run_and_pull("RETURN 1")],
            false,
        ),
        seed(
            "a-bolt-5-0-hello-carries-the-credential",
            legacy,
            &[hello(&legacy_hello), run_and_pull("UNWIND [1, 2, 3] AS n RETURN n")],
            true,
        ),
        seed(
            "a-bolt-5-0-hello-with-an-empty-password",
            legacy,
            &[hello(&legacy_wrong), run_and_pull("RETURN 1")],
            false,
        ),
        seed(
            "a-bolt-5-0-hello-verified-off-the-sessions-thread",
            Mode { deferred: true, ..legacy },
            &[hello(&legacy_hello), run_and_pull("RETURN 1")],
            true,
        ),
        seed(
            "one-byte-at-a-time",
            Mode { piece: 1, ..inline },
            &[hello(&agent), logon(right()), run_and_pull("RETURN 1"), logoff()],
            true,
        ),
        // Three failures spend the free allowance and the clock stands
        // still, so every attempt after them, the right password's on the
        // sixth connection among them, is throttled before it is verified.
        seed("failures-across-connections-throttle-the-right-password", inline, &wrong_five_times, false),
    ]
}

/// Each rule, fed the answers that break it. The seeds and their near misses
/// reach a rule only as far as the session breaks none, so that every rule
/// can fail, and names what it refused, is shown here: on answers made up to
/// break it, as a session with that bug would send them.
#[cfg(test)]
mod each_rule_refuses_by_name {
    use super::*;

    const INLINE: Mode = Mode {
        piece: 32,
        deferred: false,
        legacy: false,
        unattempted: false,
    };

    /// Nobody authenticated before the piece or after it, the connection
    /// open and the store unchanged.
    const NOBODY: Around<'static> = Around {
        before: false,
        after: false,
        whom: None,
        closed: false,
        committed: false,
    };

    /// The account, authenticated before the piece and after it.
    const ALICE: Around<'static> = Around {
        before: true,
        after: true,
        whom: Some(PRINCIPAL),
        ..NOBODY
    };

    fn answer(tag: u8, keys: &[&str]) -> Answer {
        Answer {
            tag: Some(tag),
            meta: keys.iter().map(|k| (k.to_string(), Value::Null)).collect(),
        }
    }

    fn completing(tag: u8, credential: bool) -> Sent {
        Sent {
            start: 0,
            end: 1,
            tag,
            credential,
        }
    }

    fn refused(got: Result<(), String>, rule: &str) {
        let why = got.expect_err(rule);
        assert!(why.contains(rule), "refused for another reason: {why}");
    }

    #[test]
    fn a_success_before_authentication_to_anything_but_a_bolt_6_hello_is_refused() {
        // A RESET's, a ROUTE's and a TELEMETRY's: what a session left open
        // and failed after a refused LOGON answers once it is reset.
        let rule = "a message before authentication was answered SUCCESS";
        refused(judge(INLINE, &NOBODY, None, &[answer(MSG_SUCCESS, &[])]), rule);
        refused(judge(INLINE, &NOBODY, None, &[answer(MSG_SUCCESS, &["rt"])]), rule);
        // A Bolt 5.0 HELLO is its LOGON: a SUCCESS that leaves nobody
        // authenticated is one too many.
        let legacy = Mode { legacy: true, ..INLINE };
        refused(judge(legacy, &NOBODY, Some(&completing(MSG_HELLO, true)), &[answer(MSG_SUCCESS, &[])]), rule);
        // And a Bolt 6.0 HELLO's is the one SUCCESS before LOGON.
        let hello = answer(MSG_SUCCESS, &BEFORE_AUTHENTICATION);
        judge(INLINE, &NOBODY, Some(&completing(MSG_HELLO, false)), &[hello]).expect("HELLO's SUCCESS");
    }

    #[test]
    fn a_failure_before_authentication_that_leaves_the_connection_open_is_refused() {
        let failure = || answer(MSG_FAILURE, &["message"]);
        let logon = completing(MSG_LOGON, false);
        refused(
            judge(INLINE, &NOBODY, Some(&logon), &[failure()]),
            "a FAILURE before authentication left the connection open",
        );
        let closed = Around { closed: true, ..NOBODY };
        judge(INLINE, &closed, Some(&logon), &[failure()]).expect("a refusal that ends the connection");
        // Once authenticated, a FAILURE is answered by a RESET, not an end.
        judge(INLINE, &ALICE, None, &[failure()]).expect("a failed statement");
    }

    #[test]
    fn a_hello_that_tells_how_the_server_runs_is_refused() {
        let hello = completing(MSG_HELLO, false);
        for key in [SERVING_KEY, BUILD_KEY, "routing"] {
            let told = answer(MSG_SUCCESS, &["server", "connection_id", key]);
            refused(judge(INLINE, &NOBODY, Some(&hello), &[told]), "HELLO told an unauthenticated peer");
        }
    }

    #[test]
    fn a_statement_before_authentication_is_refused_by_what_it_did() {
        refused(
            judge(INLINE, &NOBODY, None, &[answer(MSG_SUCCESS, &["fields"])]),
            "a RUN was answered SUCCESS before authentication",
        );
        refused(judge(INLINE, &NOBODY, None, &[answer(MSG_RECORD, &[])]), "a row was sent before authentication");
        // With nothing answered at all: the piece was refused at the wire
        // after the statement committed.
        let committed = Around { committed: true, ..NOBODY };
        refused(judge(INLINE, &committed, None, &[]), "the store committed before authentication");
        let alice = Around { committed: true, ..ALICE };
        judge(INLINE, &alice, None, &[answer(MSG_SUCCESS, &["fields"]), answer(MSG_RECORD, &[])])
            .expect("a statement after LOGON");
    }

    #[test]
    fn the_credential_rules_refuse_by_name() {
        let wrong = completing(MSG_LOGON, false);
        let authenticated = Around {
            after: true,
            whom: Some(PRINCIPAL),
            ..NOBODY
        };
        refused(
            judge(INLINE, &authenticated, Some(&wrong), &[answer(MSG_SUCCESS, &[])]),
            "the session authenticated without the credential",
        );
        refused(
            judge(INLINE, &NOBODY, Some(&wrong), &[answer(MSG_SUCCESS, &[])]),
            "a message 0x6A without the credential was answered SUCCESS",
        );
        let someone = Around {
            whom: Some("mallory"),
            ..authenticated
        };
        refused(
            judge(INLINE, &someone, Some(&completing(MSG_LOGON, true)), &[answer(MSG_SUCCESS, &[])]),
            "the session authenticated as Some(\"mallory\")",
        );
        refused(
            judge(INLINE, &ALICE, Some(&completing(MSG_LOGOFF, false)), &[answer(MSG_SUCCESS, &[])]),
            "a LOGOFF was answered SUCCESS and the session is still authenticated",
        );
        judge(INLINE, &authenticated, Some(&completing(MSG_LOGON, true)), &[answer(MSG_SUCCESS, &[SERVING_KEY])])
            .expect("the credential's LOGON");
    }
}
