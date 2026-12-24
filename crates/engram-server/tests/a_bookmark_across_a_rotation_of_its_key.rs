#![allow(clippy::disallowed_methods)]
//! Bookmarks across a rotation of their key (H6), through the server's own
//! bookmark key — the one [`session_security`] builds over the key ring.
//!
//! The bookmark key lives in a reserved realm of the ring, and the scheduled
//! rotation rotates that realm like any other. Before H6 a session sealed its
//! bookmarks under the key that was current at boot, on a nonce stream taken
//! from the ring's CURRENT generation: after a rotation the streams started
//! again from the new generation's fence, under the old key, and the nonces
//! repeated. The stream id rode in every nonce, too, so a bookmark told a
//! tenant how many sessions had sealed one before it.
//!
//! The nonce is now derived from the realm and the point sealed, so one point
//! is one bookmark — and the point is the tenant's own graph's last commit,
//! not the store's clock, or equal bookmarks would say that no other tenant
//! had committed in between.

use std::collections::BTreeMap;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::mpsc::{Receiver, channel};
use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, Instant};

use engram_authz::{
    Action, AuthError, AuthMethod, Authenticator, Credentials, Effect, Grant, PolicySnapshot,
    Principal, PrincipalParts, Resource,
};
use engram_bolt::{
    AdminContext, AdminExecutor, AdminRefusal, BoltServer, Decoder, GraphResolver, Pack,
    ResolveError, SessionSecurity,
};
use engram_crypto::{
    Custodian, KeyEpoch, KeyError, KeyId, KeyMaterial, KeyRing, KeyRingConfig, KeyTable,
    LocalCustodian, MemoryKeyTable, Sealer, Secret, StreamId, SystemKeyRng, WrappedKey,
};
use engram_cypher::Value;
use engram_graph::Graph;
use engram_key::{Namespace, Realm};
use engram_server::auth::{Administered, BOOKMARK_KEY_REALM, session_security};
use engram_server::config::SecurityConfig;
use engram_store::Store;
use engram_test_tls::{Stream, pki};

/// A bearer "token" is the subject; every subject is a reader and writer of
/// realms 1 and 2.
struct Tokens;

impl Authenticator for Tokens {
    fn accepts(&self, c: &Credentials<'_>) -> bool {
        matches!(c, Credentials::Bearer { .. })
    }
    fn authenticate(&self, c: &Credentials<'_>, now_ms: u64) -> Result<Principal, AuthError> {
        let Credentials::Bearer { token } = *c else {
            return Err(AuthError::Malformed);
        };
        Ok(Principal::new(PrincipalParts {
            subject: token.into(),
            issuer: "https://idp.test".into(),
            realms: [Realm(1), Realm(2)].into_iter().collect(),
            roles: ["rw".to_string()].into_iter().collect(),
            authenticated_at_ms: now_ms,
            expires_at_ms: Some(now_ms + 60_000),
            method: Some(AuthMethod::Oidc),
            ..PrincipalParts::default()
        }))
    }
}

/// No administration: these sessions only commit and begin.
struct NoAdmin;

impl AdminExecutor for NoAdmin {
    fn execute(
        &self,
        _: &mut AdminContext<'_>,
        _: &engram_cypher::AdminCmd,
    ) -> Result<engram_graph::QueryResult, AdminRefusal> {
        Err(AdminRefusal::forbidden("no administration here"))
    }
}

/// A key manager in an outage, for one key: an unwrap of the stalled key
/// waits until the stall is lifted, or answers `Unavailable` after its
/// timeout as a remote custodian would. Every other key unwraps at once.
struct Stalling {
    inner: LocalCustodian,
    /// The stalled key, and whether an unwrap of it is waiting now.
    state: Mutex<(Option<KeyId>, bool)>,
    moved: Condvar,
    /// Whether it says it is a call to another process, as OpenBao is.
    remote: bool,
}

impl Stalling {
    const TIMEOUT: Duration = Duration::from_secs(5);

    fn new() -> Stalling {
        Stalling::with(false)
    }

    /// A key manager in another process: the ring knows an unwrap of its is
    /// a round trip.
    fn remote() -> Stalling {
        Stalling::with(true)
    }

    fn with(remote: bool) -> Stalling {
        Stalling {
            inner: LocalCustodian::new(vec![(1, [7; 32])], Arc::new(SystemKeyRng::new())),
            state: Mutex::new((None, false)),
            moved: Condvar::new(),
            remote,
        }
    }

    fn stall(&self, id: KeyId) {
        self.state.lock().expect("state").0 = Some(id);
    }

    fn lift(&self) {
        self.state.lock().expect("state").0 = None;
        self.moved.notify_all();
    }

    /// Until an unwrap of the stalled key is waiting.
    fn wait_until_stalled(&self) {
        let (s, t) = self
            .moved
            .wait_timeout_while(self.state.lock().expect("state"), Stalling::TIMEOUT, |s| !s.1)
            .expect("state");
        assert!(!t.timed_out() || s.1, "nothing asked the custodian for the stalled key");
    }
}

impl Custodian for Stalling {
    fn name(&self) -> &str {
        self.inner.name()
    }
    fn root_epoch(&self) -> u32 {
        self.inner.root_epoch()
    }
    fn is_remote(&self) -> bool {
        self.remote
    }
    fn wrap(&self, id: KeyId, material: &KeyMaterial) -> Result<WrappedKey, KeyError> {
        self.inner.wrap(id, material)
    }
    fn unwrap(&self, id: KeyId, wrapped: &WrappedKey) -> Result<KeyMaterial, KeyError> {
        let mut s = self.state.lock().expect("state");
        if s.0 == Some(id) {
            s.1 = true;
            self.moved.notify_all();
            let (mut s, t) = self
                .moved
                .wait_timeout_while(s, Stalling::TIMEOUT, |s| s.0 == Some(id))
                .expect("state");
            s.1 = false;
            if t.timed_out() {
                return Err(KeyError::Unavailable {
                    detail: "the key manager did not answer".into(),
                });
            }
        }
        self.inner.unwrap(id, wrapped)
    }
}

struct Rig {
    ring: Arc<KeyRing>,
    security: Arc<SessionSecurity>,
    graphs: BTreeMap<u32, Arc<Graph>>,
}

impl Rig {
    fn new() -> Rig {
        Rig::over(Arc::new(LocalCustodian::new(vec![(1, [7; 32])], Arc::new(SystemKeyRng::new()))))
    }

    /// The rig, its key ring wrapped by `custodian`.
    fn over(custodian: Arc<dyn Custodian>) -> Rig {
        Rig::over_with(custodian, KeyRingConfig::default())
    }

    /// [`Rig::over`], its key ring tuned by `cfg`.
    fn over_with(custodian: Arc<dyn Custodian>, cfg: KeyRingConfig) -> Rig {
        let rng = Arc::new(SystemKeyRng::new());
        let table: Arc<dyn KeyTable> = Arc::new(MemoryKeyTable::new());
        let ring = Arc::new(KeyRing::new(custodian, table, rng, cfg));
        let mut snap = PolicySnapshot::new();
        snap.declare_role("rw", None).expect("role");
        for r in [1, 2] {
            for action in [Action::Read, Action::Write] {
                snap.grant(Grant::new("rw", Effect::Allow, action, Resource::Realm(Realm(r))).expect("grant"))
                    .expect("grant");
            }
        }
        let built = session_security(
            &SecurityConfig::default(),
            engram_authz::RealmsServed::new(2),
            engram_server::ServerConfig::default().auth_threads,
            Namespace(1),
            Some(&ring),
            None,
            Administered {
                policy: Arc::new(arc_swap::ArcSwap::from_pointee(snap)),
                admin: Arc::new(NoAdmin),
                bootstrap: None,
            },
            None,
        )
        .expect("session security");
        // The server's bookmark key as built, with a test authenticator in
        // front of it.
        let mut security = (*built).clone();
        security.authenticator = Arc::new(Tokens);
        let store = Store::new();
        let graphs = [1, 2]
            .into_iter()
            .map(|r| (r, Arc::new(Graph::new(store.clone(), Realm(r), Namespace(1)))))
            .collect();
        Rig {
            ring,
            security: Arc::new(security),
            graphs,
        }
    }

    /// A session logged on and bound to `realm`.
    fn ready(&self, realm: u32) -> BoltServer {
        let graphs = self.graphs.clone();
        let resolver: Arc<GraphResolver> = Arc::new(move |r: Realm, n: Namespace| {
            (n == Namespace(1))
                .then(|| graphs.get(&r.0).cloned())
                .flatten()
                .ok_or(ResolveError::NotServed)
        });
        let mut s = BoltServer::routed(resolver, Arc::clone(&self.graphs[&1]));
        s.set_security(Arc::clone(&self.security));
        s.set_peer_addr("10.0.0.7".into());
        s.feed(&V54).expect("handshake");
        let hello = replies(&s.feed(&msg(0x01, vec![map(&[("realm", Value::Int(i64::from(realm)))])])).expect("hello"));
        assert_eq!(hello[0].0, 0x70, "hello: {hello:?}");
        let logon = replies(
            &s.feed(&msg(0x6A, vec![map(&[("scheme", st("bearer")), ("credentials", st("tess"))])]))
                .expect("logon"),
        );
        assert_eq!(logon[0].0, 0x70, "logon: {logon:?}");
        s
    }

    /// The bookmark of each of `per` commits in each of `sessions` fresh
    /// sessions bound to `realm`.
    fn commits(&self, realm: u32, sessions: usize, per: usize) -> Vec<String> {
        let mut out = Vec::new();
        for _ in 0..sessions {
            let mut s = self.ready(realm);
            for _ in 0..per {
                out.push(bookmark(&run(&mut s, "CREATE (:B)")));
            }
        }
        out
    }

    fn rotate_the_bookmark_key(&self) -> KeyEpoch {
        self.ring
            .rotate(BOOKMARK_KEY_REALM, 2_000)
            .expect("the bookmark realm rotates like any other")
    }
}

// ─── Wire helpers ───────────────────────────────────────────────────────────

const V54: [u8; 20] = [0x60, 0x60, 0xB0, 0x17, 0, 0, 4, 5, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];

fn msg(tag: u8, fields: Vec<Pack>) -> Vec<u8> {
    let mut payload = Vec::new();
    engram_bolt::packstream::encode_struct(tag, &fields, &mut payload).expect("encode");
    let mut out = (payload.len() as u16).to_be_bytes().to_vec();
    out.extend_from_slice(&payload);
    out.extend_from_slice(&[0, 0]);
    out
}

fn map(pairs: &[(&str, Value)]) -> Pack {
    Pack::Value(Value::Map(pairs.iter().map(|(k, v)| (k.to_string(), v.clone())).collect()))
}

fn st(v: &str) -> Value {
    Value::Str(v.into())
}

/// `(tag, first field as a map)` per reply message.
fn replies(bytes: &[u8]) -> Vec<(u8, BTreeMap<String, Value>)> {
    let mut out = Vec::new();
    let (mut at, mut payload) = (0usize, Vec::new());
    while at + 2 <= bytes.len() {
        let size = u16::from_be_bytes([bytes[at], bytes[at + 1]]) as usize;
        at += 2;
        if size == 0 {
            if let Ok(Pack::Struct { tag, fields }) = Decoder::new(&payload).decode() {
                let m = match fields.into_iter().next().map(|f| f.into_value()) {
                    Some(Ok(Value::Map(m))) => m,
                    _ => BTreeMap::new(),
                };
                out.push((tag, m));
            }
            payload.clear();
            continue;
        }
        payload.extend_from_slice(&bytes[at..at + size]);
        at += size;
    }
    out
}

fn run(s: &mut BoltServer, q: &str) -> Vec<(u8, BTreeMap<String, Value>)> {
    let mut b = msg(0x10, vec![Pack::Value(st(q)), map(&[]), map(&[])]);
    b.extend(msg(0x3F, vec![map(&[("n", Value::Int(-1))])]));
    replies(&s.feed(&b).expect("run"))
}

fn bookmark(r: &[(u8, BTreeMap<String, Value>)]) -> String {
    match r.last().and_then(|x| x.1.get("bookmark")) {
        Some(Value::Str(b)) => b.clone(),
        other => panic!("no bookmark: {other:?} in {r:?}"),
    }
}

/// BEGIN with `extras`: the first reply. The session is left ready either
/// way.
fn begin_with(s: &mut BoltServer, extras: &[(&str, Value)]) -> (u8, BTreeMap<String, Value>) {
    let mut r = replies(&s.feed(&msg(0x11, vec![map(extras)])).expect("begin"));
    assert!(!r.is_empty(), "BEGIN is answered");
    assert_eq!(replies(&s.feed(&msg(0x0F, vec![])).expect("reset"))[0].0, 0x70);
    r.remove(0)
}

/// BEGIN on `bm`: `true` if the session accepted it. The session is left
/// ready either way.
fn begins(s: &mut BoltServer, bm: &str) -> bool {
    let r = replies(
        &s.feed(&msg(0x11, vec![map(&[("bookmarks", Value::List(Arc::new(vec![st(bm)])))])]))
            .expect("begin"),
    );
    let accepted = match r.first() {
        Some((0x70, _)) => true,
        Some((0x7F, m)) => {
            assert_eq!(
                m.get("code"),
                Some(&st("Neo.ClientError.Transaction.InvalidBookmark")),
                "a refused bookmark is refused as a bookmark"
            );
            false
        }
        other => panic!("BEGIN answered {other:?}"),
    };
    assert_eq!(replies(&s.feed(&msg(0x0F, vec![])).expect("reset"))[0].0, 0x70);
    accepted
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn unhex(h: &str) -> Vec<u8> {
    (0..h.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&h[i..i + 2], 16).expect("hex"))
        .collect()
}

/// A bookmark's key generation and nonce, read out of its envelope. Both
/// layouts: `eg2:` is the one this file first ran against, before H6.
fn envelope(bm: &str) -> (u32, [u8; 12]) {
    let (bytes, epoch, nonce) = if let Some(h) = bm.strip_prefix("eg2:") {
        // version, algorithm, epoch:4, nonce:12, ciphertext, tag
        (unhex(h), 2..6, 6..18)
    } else if let Some(h) = bm.strip_prefix("eg3:") {
        // version, epoch:4, nonce:12, ciphertext, tag
        (unhex(h), 1..5, 5..17)
    } else {
        panic!("not a bookmark this server issues: {bm}");
    };
    (
        u32::from_be_bytes(bytes[epoch].try_into().expect("epoch")),
        bytes[nonce].try_into().expect("nonce"),
    )
}

// ─── The tests ──────────────────────────────────────────────────────────────

#[test]
fn a_bookmark_sealed_after_its_key_rotates_never_repeats_a_nonce() {
    let rig = Rig::new();
    let mut bookmarks = rig.commits(1, 3, 2);
    bookmarks.extend(rig.commits(2, 2, 2));
    rig.rotate_the_bookmark_key();
    bookmarks.extend(rig.commits(1, 3, 2));
    bookmarks.extend(rig.commits(2, 2, 2));
    // One nonce for two different bookmarks is the GCM failure: it hands out
    // the XOR of what they seal and the key to forge with.
    let mut seen: BTreeMap<[u8; 12], &String> = BTreeMap::new();
    for b in &bookmarks {
        if let Some(prev) = seen.insert(envelope(b).1, b) {
            assert_eq!(prev, b, "one nonce sealed two different bookmarks across a rotation of their key");
        }
    }
    assert_eq!(seen.len(), bookmarks.len(), "every commit named a point of its own");
}

#[test]
fn a_bookmark_from_before_a_rotation_still_opens() {
    let rig = Rig::new();
    let mut kept = rig.ready(1);
    let before = bookmark(&run(&mut kept, "CREATE (:B)"));
    let (epoch_before, _) = envelope(&before);
    let rotated = rig.rotate_the_bookmark_key();
    // A session that was open across the rotation and one opened after it
    // both seal under the new generation.
    let after_kept = bookmark(&run(&mut kept, "CREATE (:B)"));
    let after_new = rig.commits(1, 1, 1).remove(0);
    for after in [&after_kept, &after_new] {
        assert_eq!(
            envelope(after).0,
            rotated.0,
            "a bookmark sealed after the rotation names the new generation, not generation {epoch_before}"
        );
    }
    let mut s = rig.ready(1);
    assert!(begins(&mut s, &before), "a bookmark from before the rotation opens");
    assert!(begins(&mut s, &after_kept));
    assert!(begins(&mut s, &after_new));
}

#[test]
fn a_forged_bookmark_is_refused() {
    let rig = Rig::new();
    let genuine = rig.commits(1, 1, 1).remove(0);
    let mut s = rig.ready(1);
    assert!(begins(&mut s, &genuine));
    let (prefix, body) = genuine.split_at(4);
    let bytes = unhex(body);
    // Every altered byte, header included: the generation and the version are
    // authenticated like the timestamp is.
    for i in 0..bytes.len() {
        let mut b = bytes.clone();
        b[i] ^= 0x01;
        assert!(!begins(&mut s, &format!("{prefix}{}", hex(&b))), "byte {i} altered opened");
    }
    for forged in [
        String::new(),
        prefix.to_string(),
        format!("{prefix}{}", &body[..body.len() - 2]),
        format!("{genuine}00"),
        format!("{prefix}zz{}", &body[2..]),
        "eg:12345".to_string(),
    ] {
        assert!(!begins(&mut s, &forged), "{forged:?} opened");
    }
    // The pre-H6 construction is refused as malformed even when it is sealed
    // under the bookmark key itself: nothing the old nonce streams produced,
    // or a forgery built from their repeats, opens.
    let dek = rig
        .ring
        .key(KeyId::new(BOOKMARK_KEY_REALM, KeyEpoch(1)))
        .expect("the bookmark key");
    let mut binding = b"engram-bookmark\0".to_vec();
    binding.extend_from_slice(&1u32.to_be_bytes());
    let old = Sealer::shared(dek, StreamId(4_000)).seal_bound(&Secret::new(7u64.to_be_bytes().to_vec()), &binding);
    assert!(!begins(&mut s, &format!("eg2:{}", hex(&old))), "a bookmark in the pre-H6 format opened");
}

#[test]
fn a_bookmark_opens_in_no_other_realm() {
    let rig = Rig::new();
    let one = rig.commits(1, 1, 1).remove(0);
    let two = rig.commits(2, 1, 1).remove(0);
    let (mut in_one, mut in_two) = (rig.ready(1), rig.ready(2));
    assert!(begins(&mut in_one, &one) && begins(&mut in_two, &two));
    assert!(!begins(&mut in_two, &one), "realm 1's bookmark opened in realm 2");
    assert!(!begins(&mut in_one, &two), "realm 2's bookmark opened in realm 1");
    rig.rotate_the_bookmark_key();
    assert!(!begins(&mut in_two, &one), "nor after a rotation");
    let one_after = rig.commits(1, 1, 1).remove(0);
    assert!(!begins(&mut in_two, &one_after));
    assert!(begins(&mut in_one, &one_after));
}

#[test]
fn a_bookmark_reveals_no_count_of_other_sessions() {
    let rig = Rig::new();
    rig.commits(1, 1, 1);
    // Tenant 1 reads twice at one commit point, in two sessions, with a
    // different number of tenant 2's sessions between: its bookmark names
    // the point and nothing about who else was served meanwhile.
    let read = |rig: &Rig| bookmark(&run(&mut rig.ready(1), "RETURN 1"));
    let first = read(&rig);
    // A bookmark at all: the empty string sent when the key cannot be
    // produced, or any constant, would pass the equality below.
    assert_eq!(
        envelope(&first).0,
        rig.ring.current_epoch(BOOKMARK_KEY_REALM).expect("the bookmark key").0,
        "a read is sent a bookmark sealed under the current generation"
    );
    for n in [1, 5] {
        for _ in 0..n {
            bookmark(&run(&mut rig.ready(2), "RETURN 1"));
        }
        assert_eq!(read(&rig), first, "tenant 1's bookmark at one point changed across {n} of tenant 2's sessions");
    }
    rig.commits(1, 1, 1);
    assert_ne!(read(&rig), first, "tenant 1's own commit moves the point its bookmark names");
}

/// The point a bookmark names is its tenant's own: the store timestamp of the
/// last commit that published a write of its graph's. The store's clock,
/// which every tenant's commits move, was sealed before: a tenant rereading
/// one point was handed the same bookmark until ANY realm committed and a new
/// one after, so polling `RETURN 1` faster than commits land timed every
/// other tenant's commits, and all but counted them.
#[test]
fn a_bookmark_reveals_no_commit_of_another_tenant() {
    let rig = Rig::new();
    let committed = rig.commits(1, 1, 1).remove(0);
    let mut reader = rig.ready(1);
    let mut read = || bookmark(&run(&mut reader, "RETURN 1"));
    let first = read();
    assert_eq!(first, committed, "a read names the point of its tenant's last commit");
    for n in [1, 5] {
        rig.commits(2, 1, n);
        assert_eq!(read(), first, "tenant 1's bookmark moved across {n} of tenant 2's commits");
    }
    // Nor does another tenant's explicit transaction move it.
    let mut other = rig.ready(2);
    for m in [
        msg(0x11, vec![map(&[])]),
        msg(0x10, vec![Pack::Value(st("CREATE (:B)")), map(&[]), map(&[])]),
        msg(0x3F, vec![map(&[("n", Value::Int(-1))])]),
        msg(0x12, vec![]),
    ] {
        let r = replies(&other.feed(&m).expect("tenant 2's transaction"));
        assert_eq!(r.last().map(|x| x.0), Some(0x70), "tenant 2's transaction: {r:?}");
    }
    assert_eq!(read(), first, "tenant 1's bookmark moved across tenant 2's transaction");
    // Its own commit moves it, and its next read names that commit.
    let own = rig.commits(1, 1, 1).remove(0);
    assert_ne!(own, first, "tenant 1's own commit moves its bookmark");
    assert_eq!(read(), own, "a read after the tenant's commit names that commit");
}

/// A bookmark names its generation, and a generation no longer resident in
/// the ring is the custodian's to unwrap when a bookmark naming it arrives —
/// with a remote key manager a round trip, and in an outage one that waits
/// out its timeout. Any tenant can relabel its own bookmark to an older live
/// generation (the epochs are small and public). Resolved under the lock
/// every session's next bookmark takes, that one BEGIN held every other
/// session's reply, after any key change anywhere in the ring, for as long as
/// the custodian took.
#[test]
fn a_stalled_unwrap_of_one_bookmark_generation_holds_no_other_sessions_bookmark() {
    let custodian = Arc::new(Stalling::new());
    let rig = Rig::over(Arc::clone(&custodian) as Arc<dyn Custodian>);
    rig.rotate_the_bookmark_key();
    // Generation 1 was unwrapped at boot; now it is not resident.
    rig.ring.evict(BOOKMARK_KEY_REALM);
    let mut victim = rig.ready(2);
    let before = bookmark(&run(&mut victim, "RETURN 1"));
    let mut attacker = rig.ready(1);
    let mut relabelled = unhex(&bookmark(&run(&mut attacker, "RETURN 1"))["eg3:".len()..]);
    relabelled[1..5].copy_from_slice(&1u32.to_be_bytes());
    let relabelled = format!("eg3:{}", hex(&relabelled));
    custodian.stall(KeyId::new(BOOKMARK_KEY_REALM, KeyEpoch(1)));
    let attack = std::thread::spawn(move || begins(&mut attacker, &relabelled));
    custodian.wait_until_stalled();
    // A key change anywhere in the ring: every session re-takes its bookmark
    // generation at its next bookmark.
    rig.ring.provision(Realm(50), 3_000).expect("another realm's key");
    let asked = Instant::now();
    let after = bookmark(&run(&mut victim, "RETURN 1"));
    let waited = asked.elapsed();
    custodian.lift();
    assert!(!attack.join().expect("the attacker's session"), "a relabelled bookmark opened");
    assert_eq!(after, before, "the victim's point, under the current generation, as before");
    assert!(
        waited < Duration::from_secs(2),
        "another session's stalled unwrap held this session's bookmark for {waited:?}"
    );
}

/// A bookmark names its generation, and under a remote key manager a
/// generation the ring no longer held was unwrapped where the bookmark was
/// opened: on the presenting session's engine worker, inside its BEGIN. In
/// an outage that BEGIN waited out the custodian's timeout, and every
/// session queued behind it on that worker waited with it (remediation plan
/// M26, the H6 follow-up). Any tenant can present one: it names a live
/// generation of its own bookmarks, or relabels one to an older epoch.
///
/// The bookmark realm's live generations are now kept resident, whatever
/// else the ring is asked to hold, so its bookmark opens at once; and a
/// generation the ring holds no copy of all the same is refused at once,
/// never unwrapped on the worker.
#[test]
fn a_bookmark_of_an_evicted_generation_does_not_stall_its_worker() {
    let custodian = Arc::new(Stalling::remote());
    let rig = Rig::over_with(
        Arc::clone(&custodian) as Arc<dyn Custodian>,
        KeyRingConfig {
            max_resident: 8,
            ..KeyRingConfig::default()
        },
    );
    let older = rig.commits(1, 1, 1).remove(0);
    rig.rotate_the_bookmark_key();
    let newer = rig.commits(1, 1, 1).remove(0);
    assert_eq!(envelope(&older).0, 1, "sealed under the first generation");
    // Other realms' keys, five times what the ring holds at once.
    for realm in 100..140 {
        let id = rig.ring.provision(Realm(realm), 3_000).expect("another realm's key");
        rig.ring.key(id).expect("resident");
    }
    let first = KeyId::new(BOOKMARK_KEY_REALM, KeyEpoch(1));
    custodian.stall(first);
    let mut s = rig.ready(1);
    let asked = Instant::now();
    let opened = begins(&mut s, &older);
    let waited = asked.elapsed();
    custodian.lift();
    assert!(
        waited < Duration::from_secs(2),
        "a bookmark of a generation the ring evicted held its session's worker for {waited:?}"
    );
    assert!(opened, "a live generation's bookmark opens: the bookmark realm's generations stay resident");
    assert!(begins(&mut s, &newer));

    // Dropped from the ring all the same, and the sessions' ciphers with it
    // (a key change anywhere): refused at once, not waited for — and as
    // transient, not as a bookmark this server did not issue
    // (`a_bookmark_of_a_generation_the_ring_does_not_hold_is_refused_transiently`).
    rig.ring.evict(BOOKMARK_KEY_REALM);
    rig.ring.provision(Realm(50), 3_000).expect("another realm's key");
    custodian.stall(first);
    let asked = Instant::now();
    let (tag, m) = begin_with(&mut s, &[("bookmarks", Value::List(Arc::new(vec![st(&older)])))]);
    let waited = asked.elapsed();
    custodian.lift();
    assert!(
        waited < Duration::from_secs(2),
        "a bookmark of a generation the ring holds no copy of held its session's worker for {waited:?}"
    );
    assert_eq!(tag, 0x7F, "a generation the ring could only fetch over the network was opened inline: {m:?}");
    assert_eq!(m.get("code"), Some(&st(UNAVAILABLE)), "{m:?}");
}

/// The code a bookmark is refused with when the generation of the bookmark
/// key it names cannot be produced right now.
const UNAVAILABLE: &str = "Neo.TransientError.General.DatabaseUnavailable";

/// A bookmark of a live generation the ring holds no copy of, under a remote
/// key manager, is refused at once rather than fetched on the session's
/// worker (above). It is still this server's bookmark, and the refusal says
/// so: it was refused as `Neo.ClientError.Transaction.InvalidBookmark`, which
/// a driver does not retry and an application reads as a bookmark of
/// another server — so it drops the causal chain the bookmark carries. It is
/// refused as transient now, `keys unavailable` and a reference, as a
/// statement whose keys cannot be produced is, on `BEGIN`, on an autocommit
/// `RUN` and as the point a point-in-time transaction names. A bookmark of no
/// live generation is still refused as invalid.
#[test]
fn a_bookmark_of_a_generation_the_ring_does_not_hold_is_refused_transiently() {
    let rig = Rig::over(Arc::new(Stalling::remote()));
    let older = rig.commits(1, 1, 1).remove(0);
    rig.rotate_the_bookmark_key();
    // The ring holds no copy of the bookmark realm's generations, and every
    // session re-takes its own at its next bookmark (a key change anywhere).
    rig.ring.evict(BOOKMARK_KEY_REALM);
    rig.ring.provision(Realm(50), 3_000).expect("another realm's key");
    let mut s = rig.ready(1);
    let bookmarks = |bm: &str| ("bookmarks", Value::List(Arc::new(vec![st(bm)])));
    let refusals = [
        ("BEGIN", begin_with(&mut s, &[bookmarks(&older)])),
        ("RUN", {
            let mut r = replies(
                &s.feed(&msg(0x10, vec![Pack::Value(st("RETURN 1")), map(&[]), map(&[bookmarks(&older)])]))
                    .expect("run"),
            );
            assert_eq!(replies(&s.feed(&msg(0x0F, vec![])).expect("reset"))[0].0, 0x70);
            r.remove(0)
        }),
        ("engram.asOf", begin_with(&mut s, &[("engram.asOf", st(&older))])),
    ];
    for (on, (tag, m)) in refusals {
        assert_eq!(tag, 0x7F, "{on}: a bookmark the ring holds no key for opened: {m:?}");
        assert_eq!(
            m.get("code"),
            Some(&st(UNAVAILABLE)),
            "{on}: a bookmark of a live generation the ring could not produce was refused as not this server's: {m:?}"
        );
        let Some(Value::Str(told)) = m.get("message") else {
            panic!("{on}: no message: {m:?}");
        };
        assert!(told.contains("keys unavailable (reference "), "{on}: no reference: {told}");
        assert!(
            !told.contains("pending") && !told.contains(&BOOKMARK_KEY_REALM.0.to_string()),
            "{on}: the client was told what the ring said: {told}"
        );
    }
    // A bookmark relabelled to a generation that never was, or to one no
    // bookmark is sealed under, is not this server's: refused as invalid.
    let body = unhex(&older["eg3:".len()..]);
    for epoch in [99u32, engram_crypto::STABLE_EPOCH.0] {
        let mut forged = body.clone();
        forged[1..5].copy_from_slice(&epoch.to_be_bytes());
        assert!(!begins(&mut s, &format!("eg3:{}", hex(&forged))), "a bookmark of generation {epoch} opened");
    }
    // And a list naming one beside the bookmark the ring could not produce
    // is refused as invalid, whichever comes first: no retry opens it.
    let mut forged = body.clone();
    forged[1..5].copy_from_slice(&99u32.to_be_bytes());
    let forged = format!("eg3:{}", hex(&forged));
    for list in [[older.clone(), forged.clone()], [forged.clone(), older.clone()]] {
        let named = ("bookmarks", Value::List(Arc::new(list.iter().map(|b| st(b)).collect())));
        let (tag, m) = begin_with(&mut s, &[named]);
        assert_eq!(tag, 0x7F, "BEGIN on {list:?}: {m:?}");
        assert_eq!(
            m.get("code"),
            Some(&st("Neo.ClientError.Transaction.InvalidBookmark")),
            "a list naming a forged bookmark was refused as transient, its forged one at {}: {m:?}",
            list.iter().position(|b| *b == forged).unwrap_or(0)
        );
    }
}

// ─── Across a restart, in the shipped binary ────────────────────────────────

/// A data directory, its keystore and its configuration, gone with the test.
struct Install(PathBuf);

impl Install {
    fn new(tag: &str) -> Install {
        let root = std::env::temp_dir().join(format!("engram-bookmark-restart-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        for d in ["data", "conf"] {
            std::fs::create_dir_all(root.join(d)).expect("dir");
        }
        Install(root)
    }

    fn data(&self) -> PathBuf {
        self.0.join("data")
    }

    /// One writer of realm 7, and the keystore under `conf/`, whose unlock
    /// file sits on the data's filesystem: `allow_colocated_unlock`, a
    /// weakened default the default profile accepts. The server serves TLS,
    /// as a deployment does.
    fn config(&self) -> PathBuf {
        let phc = engram_authz::hash_password("pw", &SystemKeyRng::new(), (64, 1, 1)).expect("hash");
        let verifier = self.0.join("conf").join("wendy.phc");
        std::fs::write(&verifier, format!("{phc}\n")).expect("write");
        let lit = |p: &Path| format!("'{}'", p.display());
        let text = format!(
            "{}\n\
             [keys]\nkeystore = {}\nunlock_file = {}\nallow_colocated_unlock = true\n\n\
             [[namespace]]\nrealm = 7\nnamespace = 1\n\n\
             [[auth.role]]\nname = \"rw\"\n\
             [[auth.grant]]\nrole = \"rw\"\naction = \"read\"\nresource = \"realm:7\"\n\
             [[auth.grant]]\nrole = \"rw\"\naction = \"write\"\nresource = \"realm:7\"\n\n\
             [[auth.local]]\nsubject = \"wendy\"\nverifier = 'file:{}'\nrealms = [7]\nroles = [\"rw\"]\n",
            pki().tls_section(),
            lit(&self.0.join("conf").join("keystore")),
            lit(&self.0.join("conf").join("unlock")),
            verifier.display(),
        );
        let p = self.0.join("conf").join("engram.toml");
        std::fs::write(&p, text).expect("write");
        p
    }
}

impl Drop for Install {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// The server binary running on an install, and where it listens.
struct Process {
    child: Child,
    addr: SocketAddr,
}

impl Process {
    fn start(config: &Path, data: &Path) -> Process {
        // What an operator does after a kill: remove the dead server's lock.
        let _ = std::fs::remove_file(data.join(engram_store::dirlock::LOCK_FILE));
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
        let (tx, lines): (_, Receiver<String>) = channel();
        let err = child.stderr.take().expect("stderr");
        std::thread::spawn(move || {
            for l in BufReader::new(err).lines().map_while(Result::ok) {
                if tx.send(l).is_err() {
                    break;
                }
            }
        });
        let deadline = Instant::now() + Duration::from_secs(60);
        let mut said = Vec::new();
        let line = loop {
            match lines.recv_timeout(deadline.saturating_duration_since(Instant::now())) {
                Ok(l) if l.contains("listening on") => break l,
                Ok(l) => said.push(l),
                Err(_) => {
                    let _ = child.kill();
                    panic!("the server never said it was listening:\n{}", said.join("\n"));
                }
            }
        };
        let addr = line.rsplit("://").next().expect("an address").trim().parse().expect("the listening address");
        // The rest of what it says is drained, so its stderr never fills.
        std::thread::spawn(move || while lines.recv().is_ok() {});
        Process { child, addr }
    }
}

impl Drop for Process {
    /// Killed: a failing test never leaves a server running.
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

/// The next message on `sock`: its tag and its fields.
fn read_message(sock: &mut Stream) -> (u8, Vec<Value>) {
    let mut payload = Vec::new();
    loop {
        let mut h = [0u8; 2];
        sock.read_exact(&mut h).expect("chunk header");
        let size = u16::from_be_bytes(h) as usize;
        if size == 0 {
            if payload.is_empty() {
                continue;
            }
            let Ok(Pack::Struct { tag, fields }) = Decoder::new(&payload).decode() else {
                panic!("an undecodable message");
            };
            return (tag, fields.into_iter().filter_map(|f| f.into_value().ok()).collect());
        }
        let mut chunk = vec![0u8; size];
        sock.read_exact(&mut chunk).expect("chunk");
        payload.extend_from_slice(&chunk);
    }
}

/// The next summary on `sock`: SUCCESS or FAILURE, and its metadata.
fn read_summary(sock: &mut Stream) -> (u8, BTreeMap<String, Value>) {
    let (tag, fields) = read_message(sock);
    match fields.into_iter().next() {
        Some(Value::Map(m)) => (tag, m),
        _ => (tag, BTreeMap::new()),
    }
}

/// A connection to `addr` logged on as wendy.
fn wendy(addr: SocketAddr) -> Stream {
    let mut sock = engram_test_tls::stream(addr).expect("connect");
    sock.set_read_timeout(Some(Duration::from_secs(20))).expect("timeout");
    sock.write_all(&V54).expect("handshake");
    let mut version = [0u8; 4];
    sock.read_exact(&mut version).expect("version");
    sock.write_all(&msg(0x01, vec![map(&[])])).expect("hello");
    assert_eq!(read_summary(&mut sock).0, 0x70, "HELLO");
    sock.write_all(&msg(
        0x6A,
        vec![map(&[("scheme", st("basic")), ("principal", st("wendy")), ("credentials", st("pw"))])],
    ))
    .expect("logon");
    let (tag, m) = read_summary(&mut sock);
    assert_eq!(tag, 0x70, "wendy logs on: {m:?}");
    sock
}

/// RUN `q` and PULL it whole: its records, and the PULL's summary.
fn run_over(sock: &mut Stream, q: &str) -> (Vec<Vec<Value>>, BTreeMap<String, Value>) {
    let mut b = msg(0x10, vec![Pack::Value(st(q)), map(&[]), map(&[])]);
    b.extend(msg(0x3F, vec![map(&[("n", Value::Int(-1))])]));
    sock.write_all(&b).expect("run");
    let (tag, m) = read_summary(sock);
    assert_eq!(tag, 0x70, "{q}: {m:?}");
    let mut records = Vec::new();
    loop {
        match read_message(sock) {
            (0x71, fields) => records.push(match fields.into_iter().next() {
                Some(Value::List(row)) => row.to_vec(),
                other => panic!("a record: {other:?}"),
            }),
            (0x70, fields) => match fields.into_iter().next() {
                Some(Value::Map(m)) => return (records, m),
                _ => return (records, BTreeMap::new()),
            },
            (tag, fields) => panic!("{q}: answered 0x{tag:02X} {fields:?}"),
        }
    }
}

/// A bookmark is the server's own across a restart: the generation of the
/// bookmark key it names is the keystore's, kept beside the data, not one
/// drawn afresh at boot. A client that committed and was handed a bookmark
/// begins a transaction on it after the server is stopped and booted again
/// on the same keystore and data directory, and reads its commit there. A
/// server on another keystore did not seal it, and refuses it by name.
#[test]
fn a_bookmark_opens_after_a_restart_with_a_keystore() {
    let install = Install::new("same");
    let config = install.config();
    let first = Process::start(&config, &install.data());
    let mut sock = wendy(first.addr);
    let (_, summary) = run_over(&mut sock, "CREATE (:Kept {v: 1})");
    let bm = match summary.get("bookmark") {
        Some(Value::Str(b)) if b.starts_with("eg3:") => b.clone(),
        other => panic!("the commit's stream named no sealed bookmark: {other:?}"),
    };
    drop(sock);
    drop(first);

    let second = Process::start(&config, &install.data());
    let mut sock = wendy(second.addr);
    let bookmarks = map(&[("bookmarks", Value::List(Arc::new(vec![st(&bm)])))]);
    sock.write_all(&msg(0x11, vec![bookmarks.clone()])).expect("begin");
    let (tag, m) = read_summary(&mut sock);
    assert_eq!(tag, 0x70, "a bookmark issued before the restart was refused after it: {m:?}");
    let (read, _) = run_over(&mut sock, "MATCH (k:Kept) RETURN k.v");
    assert_eq!(read, vec![vec![Value::Int(1)]], "the transaction did not read the commit its bookmark names");
    sock.write_all(&msg(0x12, vec![])).expect("commit");
    assert_eq!(read_summary(&mut sock).0, 0x70, "COMMIT");
    drop(sock);
    drop(second);

    // Another install: its own keystore, so its own bookmark key.
    let elsewhere = Install::new("elsewhere");
    let other = Process::start(&elsewhere.config(), &elsewhere.data());
    let mut sock = wendy(other.addr);
    sock.write_all(&msg(0x11, vec![bookmarks])).expect("begin");
    let (tag, m) = read_summary(&mut sock);
    assert_eq!(tag, 0x7F, "a bookmark sealed under another keystore opened: {m:?}");
    assert_eq!(m.get("code"), Some(&st("Neo.ClientError.Transaction.InvalidBookmark")), "{m:?}");
    assert_eq!(
        m.get("message"),
        Some(&st("a bookmark was not issued by this server for this graph")),
        "the refusal names what was refused: {m:?}"
    );
}
