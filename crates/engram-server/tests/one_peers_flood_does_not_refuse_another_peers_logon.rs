#![allow(clippy::disallowed_methods)]
//! Gate G5 over the wire (remediation plan M28): a flood of what the audit
//! trail records fills the flooder's own share of it, and every other
//! peer's LOGON, and every other tenant's administration, is answered as it
//! would have been — through the server's own session security, over a real
//! trail stalled so that what it takes stays taken.
//!
//! - Before authentication, a LOGON is refused for want of room in the
//!   share its failure would take. That share was every unauthenticated
//!   peer's at once, and it was also charged with the opening and closing
//!   record of every connection, which cost the peer nothing: one host
//!   connecting and closing in a loop kept it full, and no tenant could log
//!   on. Now the unauthenticated share is divided by the source a peer comes
//!   from — an IPv6 peer by its /64 — and a record that may be dropped never
//!   takes the room a refusal needs.
//! - After authentication, a refusal an actor repeats is counted into one
//!   record a minute, per realm it is filed under. An actor naming a new
//!   realm in every refused statement made each one its interval's first, a
//!   record of its own, so counting stopped nothing. Now one actor's
//!   repetitions are counted apart under a few realms at most, and the rest
//!   together; and a tenant's administrator bound to no graph spends its own
//!   tenant's share, never the one every server administrator shares.

use std::collections::BTreeMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use engram_audit::{AuditEvent, SchemaName, StatementDigest};
use engram_authz::{
    Action, AuthError, AuthMethod, Authenticator, Credentials, Effect, Grant, PolicySnapshot, Principal,
    PrincipalParts, Resource,
};
use engram_bolt::{
    AdminContext, AdminExecutor, AdminRefusal, AuditShare, BoltServer, Decoder, GraphResolver, Pack, ResolveError,
    SessionSecurity, SourceGroup,
};
use engram_cypher::Value;
use engram_graph::Graph;
use engram_key::{Namespace, Realm};
use engram_server::audit::{self, AuditHandle, BootReport};
use engram_server::auth::{Administered, session_security};
use engram_server::config::SecurityConfig;
use engram_store::Store;

static SEQ: AtomicU64 = AtomicU64::new(0);

const SUCCESS: u8 = 0x70;
const AUDIT_UNAVAILABLE: &str = "Neo.TransientError.General.AuditUnavailable";
const FORBIDDEN: &str = "Neo.ClientError.Security.Forbidden";

struct Dir(std::path::PathBuf);

impl Dir {
    fn new(tag: &str) -> Dir {
        let root = std::env::temp_dir().join(format!(
            "engram-srv-g5-wire-{tag}-{}-{}",
            std::process::id(),
            SEQ.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = std::fs::remove_dir_all(&root);
        for d in ["conf", "audit", "beacons"] {
            std::fs::create_dir_all(root.join(d)).expect("dir");
        }
        Dir(root)
    }
}

impl Drop for Dir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn trail(d: &Dir, queue: usize) -> AuditHandle {
    let lit = |rel: &str| format!("'{}'", d.0.join(rel).display());
    let sec = SecurityConfig::parse(&format!(
        "[auth]\nmode = \"off\"\n\n[keys]\nkeystore = {}\nunlock_file = {}\n\n\
         [audit]\ndir = {}\nbeacons = {}\nqueue = {queue}\n",
        lit("conf/keystore"),
        lit("conf/unlock"),
        lit("audit"),
        lit("beacons/beacons"),
    ))
    .expect("the test configuration parses");
    let ring = audit::open_ring(sec.keys.as_ref().expect("keys"), None).expect("the keystore");
    let boot = BootReport {
        source: "test".into(),
        digest: sec.digest(),
        weakened: Vec::new(),
    };
    audit::start(&sec.audit, &sec.audit_place().expect("a place"), ring, boot).expect("the trail")
}

/// A password is `pw`. `alice` reads realm 1's graph; `k1` and `k2` are
/// key administrators of realms 1 and 2, who read nothing and so bind no
/// graph. Anyone else has no account.
struct Accounts;

impl Authenticator for Accounts {
    fn accepts(&self, c: &Credentials<'_>) -> bool {
        matches!(c, Credentials::Basic { .. })
    }

    fn authenticate(&self, c: &Credentials<'_>, now_ms: u64) -> Result<Principal, AuthError> {
        let Credentials::Basic { principal, password } = *c else {
            return Err(AuthError::Malformed);
        };
        let (realm, role) = match principal {
            "alice" => (1, "reader"),
            "k1" => (1, "key_admin"),
            "k2" => (2, "key_admin"),
            _ => return Err(AuthError::Unauthenticated),
        };
        if password != "pw" {
            return Err(AuthError::Unauthenticated);
        }
        Ok(Principal::new(PrincipalParts {
            subject: principal.into(),
            issuer: "local".into(),
            realms: [Realm(realm)].into_iter().collect(),
            roles: [role.to_string()].into_iter().collect(),
            authenticated_at_ms: now_ms,
            method: Some(AuthMethod::Local),
            ..PrincipalParts::default()
        }))
    }
}

/// Refuses every administrative statement, on the record, filed under the
/// realm it names — as the server's executor files a refusal.
struct Refuses;

impl AdminExecutor for Refuses {
    fn realm_named(&self, cmd: &engram_cypher::AdminCmd) -> Option<Realm> {
        match cmd {
            engram_cypher::AdminCmd::RotateKeys { realm } => Some(Realm(*realm)),
            _ => None,
        }
    }

    fn execute(
        &self,
        cx: &mut AdminContext<'_>,
        cmd: &engram_cypher::AdminCmd,
    ) -> Result<engram_graph::QueryResult, AdminRefusal> {
        if let Some(r) = self.realm_named(cmd) {
            cx.caller.realm = r;
        }
        let on = SchemaName(cx.caller.realm.0.to_string());
        match cx.record_refusal(AuditEvent::denied("ROTATE KEYS", on, StatementDigest(cx.caller.statement))) {
            Ok(()) => Err(AdminRefusal::forbidden("no right to rotate this realm's keys")),
            Err(_) => Err(AdminRefusal::audit_unavailable()),
        }
    }
}

/// Sessions with the server's own session security over `trail`.
struct Rig {
    security: Arc<SessionSecurity>,
    graphs: BTreeMap<u32, Arc<Graph>>,
}

impl Rig {
    fn new(trail: &AuditHandle) -> Rig {
        let mut snap = PolicySnapshot::new();
        snap.declare_role("reader", None).expect("role");
        snap.grant(Grant::new("reader", Effect::Allow, Action::Read, Resource::Realm(Realm(1))).expect("grant"))
            .expect("grant");
        let built = session_security(
            &SecurityConfig::default(),
            engram_authz::RealmsServed::new(2),
            engram_server::ServerConfig::default().auth_threads,
            Namespace(1),
            None,
            Some(trail.clone()),
            Administered {
                policy: Arc::new(arc_swap::ArcSwap::from_pointee(snap)),
                admin: Arc::new(Refuses),
                bootstrap: None,
            },
            None,
        )
        .expect("session security");
        let mut security = (*built).clone();
        security.authenticator = Arc::new(Accounts);
        // Refused for want of step-up or not, an administrative statement is
        // filed under the realm it names; these are refused by the executor.
        security.admin_step_up = false;
        let store = Store::new();
        let graphs = [1, 2]
            .into_iter()
            .map(|r| (r, Arc::new(Graph::new(store.clone(), Realm(r), Namespace(1)))))
            .collect();
        Rig {
            security: Arc::new(security),
            graphs,
        }
    }

    /// A session from `source`, past HELLO.
    fn session(&self, source: &str) -> BoltServer {
        let graphs = self.graphs.clone();
        let resolver: Arc<GraphResolver> = Arc::new(move |r: Realm, n: Namespace| {
            (n == Namespace(1)).then(|| graphs.get(&r.0).cloned()).flatten().ok_or(ResolveError::NotServed)
        });
        let mut s = BoltServer::routed(resolver, Arc::clone(&self.graphs[&1]));
        s.set_security(Arc::clone(&self.security));
        // Over TLS, as production serves, so administration is not refused
        // for its transport (decision D11): the executor refuses it.
        s.set_transport(true, true);
        s.set_peer_addr(source.into());
        s.feed(&V54).expect("handshake");
        assert_eq!(replies(&s.feed(&msg(0x01, vec![map(&[])])).expect("hello"))[0].0, SUCCESS, "HELLO");
        s
    }

    /// A LOGON from `source`: its reply's tag, and its failure code if any.
    fn logon(&self, source: &str, principal: &str, password: &str) -> (BoltServer, u8, Option<String>) {
        let mut s = self.session(source);
        let r = replies(
            &s.feed(&msg(
                0x6A,
                vec![map(&[
                    ("scheme", Value::Str("basic".into())),
                    ("principal", Value::Str(principal.into())),
                    ("credentials", Value::Str(password.into())),
                ])],
            ))
            .expect("logon"),
        );
        let (tag, m) = r.into_iter().next().expect("a reply to LOGON");
        let code = match m.get("code") {
            Some(Value::Str(c)) => Some(c.clone()),
            _ => None,
        };
        (s, tag, code)
    }
}

#[test]
fn one_peers_flood_does_not_refuse_another_peers_logon() {
    let d = Dir::new("logon");
    // The default queue: what the unauthenticated share holds is divided
    // among 64 source groups, so a queue much smaller leaves a group too
    // little room to show anything.
    let trail = trail(&d, 4_096);
    let rig = Rig::new(&trail);
    // One peer: a host, and every address of its /64.
    let host = "2001:db8:a:b::1";
    // Another peer, whose source falls in another group than the host's.
    let group = |s: &str| SourceGroup::of(s);
    let other = (1..=254)
        .map(|i| format!("192.0.2.{i}"))
        .find(|s| group(s) != group(host))
        .expect("an address in another source group");
    {
        // A slow disk: nothing the trail takes drains.
        let _stalled = trail.pause();
        // The peer connects and closes as fast as it can, inside its
        // pre-authentication slots: each connection's opening and closing
        // record is charged to the unauthenticated share, refused nowhere,
        // throttled by nothing, and costs no credential.
        for i in 0..2_000u64 {
            trail.lazy_charged(AuditShare::unauthenticated(host), Realm(0), Some(i), AuditEvent::session_opened(false));
            trail.lazy_charged(AuditShare::unauthenticated(host), Realm(0), Some(i), AuditEvent::SessionClosed);
        }
        // And it fails a login from each of two hundred addresses of its
        // /64: one peer, however many addresses it answers on, and so one
        // record and a count — never refused for want of room, which the
        // records that cost it nothing took none of.
        for i in 0..200u32 {
            let (_, tag, code) = rig.logon(&format!("2001:db8:a:b::{:x}", 0x100 + i), "mallory", "guess");
            assert_ne!(tag, SUCCESS, "mallory has no account");
            assert_ne!(
                code.as_deref(),
                Some(AUDIT_UNAVAILABLE),
                "failed login {i} from the host's /64 found no room on the trail: its addresses were counted as \
                 sources of their own, or its connections' records took the room its refusals need"
            );
        }
        let (_, tag, code) = rig.logon(host, "alice", "pw");
        assert_eq!((tag, code.as_deref()), (SUCCESS, None), "the host's own LOGON, behind its own records");
        // And four thousand IPv4 addresses of its own, each failing once, in
        // every source group but the other peer's: each a record of its own,
        // until the groups they fall in are full.
        let mut refused = 0;
        for i in 0..4_096u32 {
            let source = format!("10.0.{}.{}", i / 256, i % 256);
            if group(&source) == group(&other) {
                continue;
            }
            let (_, tag, code) = rig.logon(&source, "mallory", "guess");
            assert_ne!(tag, SUCCESS, "mallory has no account");
            refused += usize::from(code.as_deref() == Some(AUDIT_UNAVAILABLE));
        }
        assert!(refused > 0, "the flood from many addresses never filled its share: the test shows nothing");
        // Another peer logs on.
        let (_, tag, code) = rig.logon(&other, "alice", "pw");
        assert_eq!(
            (tag, code.as_deref()),
            (SUCCESS, None),
            "alice's LOGON from {other} was refused while another peer flooded the trail: the share a LOGON \
             needs room in was every unauthenticated peer's, and records that cost the flooder nothing filled it"
        );
        assert!(trail.available(), "the flood made the trail refuse every record");
    }
    trail.close();
}

/// A peer with an address in most of the source groups, over the wire
/// (remediation plan M31). Each of its addresses fails LOGON after LOGON
/// while the trail is stalled, and each failure is a record of its own: the
/// counting of each group's refusals is used up first, by sixty-four other
/// addresses there, as a flood from many addresses uses it up. The
/// unauthenticated share was divided among the groups alone, so each of the
/// peer's addresses filled its group's part, and a LOGON from any other
/// address in those groups was refused as the trail being unavailable. One
/// address now holds at most part of what its group may, and a group no
/// more than its part when every group holds records, so another address in
/// any of those groups is still answered.
#[test]
fn a_peer_spanning_many_source_groups_cannot_fill_the_unauthenticated_share() {
    const GROUPS: usize = 60;
    // Each group's counting, used up by as many addresses as it tracks.
    const TRACKED: usize = 4_096 / engram_bolt::SOURCE_GROUPS as usize;
    let d = Dir::new("spanning");
    let trail = trail(&d, 4_096);
    let rig = Rig::new(&trail);
    // Addresses by group: TRACKED to use its counting up, then the peer's,
    // then another peer's.
    let mut by_group: BTreeMap<SourceGroup, Vec<String>> = BTreeMap::new();
    for i in 0u32.. {
        let source = format!("10.{}.{}.{}", i >> 16, (i >> 8) & 0xff, i & 0xff);
        by_group.entry(SourceGroup::of(&source)).or_default().push(source);
        if by_group.values().filter(|a| a.len() >= TRACKED + 2).count() == GROUPS {
            break;
        }
    }
    by_group.retain(|_, a| a.len() >= TRACKED + 2);
    let refused_unaudited = |source: &str| {
        let (_, tag, code) = rig.logon(source, "mallory", "guess");
        assert_ne!(tag, SUCCESS, "mallory has no account");
        code.as_deref() == Some(AUDIT_UNAVAILABLE)
    };
    // Each group's counting used up while the trail drains: every address's
    // refusal is the first of its interval, and tracked.
    for addresses in by_group.values() {
        for source in &addresses[..TRACKED] {
            let deadline = Instant::now() + Duration::from_secs(10);
            while !trail.available_to(AuditShare::unauthenticated(source)) {
                assert!(Instant::now() < deadline, "the trail never drained");
                std::thread::sleep(Duration::from_millis(1));
            }
            assert!(!refused_unaudited(source), "a failed LOGON from {source} was refused off the record");
        }
    }
    // Every one of those records out of its share: a record behind them is
    // durable only once they are.
    trail
        .durable(Realm(0), None, None, AuditEvent::SessionClosed, Duration::from_secs(10))
        .expect("the trail drains");
    let other = by_group.values().next().expect("a group")[TRACKED + 1].clone();
    {
        // A slow disk: nothing the trail takes drains.
        let _stalled = trail.pause();
        let mut held = 0;
        for addresses in by_group.values() {
            let peer = &addresses[TRACKED];
            let mut n = 0;
            while !refused_unaudited(peer) {
                n += 1;
                assert!(n <= 4_096, "{peer}'s failed LOGONs were never refused for want of room: the test shows nothing");
            }
            assert!(n > 0, "{peer}'s first failed LOGON found no room: the test shows nothing");
            held += n;
        }
        assert!(
            !refused_unaudited(&other),
            "a LOGON from {other} was refused as the trail being unavailable after a peer's addresses in {GROUPS} \
             source groups held {held} records: the peer filled the unauthenticated share"
        );
        assert!(trail.available(), "the flood made the trail refuse every record");
    }
    trail.close();
}

#[test]
fn one_tenants_unbound_administrator_cannot_refuse_another_tenants() {
    let d = Dir::new("admin");
    let trail = trail(&d, 16);
    let rig = Rig::new(&trail);
    let run = |s: &mut BoltServer, q: &str| -> Option<String> {
        let mut b = msg(0x10, vec![Pack::Value(Value::Str(q.into())), map(&[]), map(&[])]);
        b.extend(msg(0x3F, vec![map(&[("n", Value::Int(-1))])]));
        let r = replies(&s.feed(&b).expect("run"));
        let failed = match r.first() {
            Some((0x7F, m)) => match m.get("code") {
                Some(Value::Str(c)) => Some(c.clone()),
                other => panic!("a failure with no code: {other:?}"),
            },
            Some((SUCCESS, _)) => None,
            other => panic!("RUN was answered {other:?}"),
        };
        if failed.is_some() {
            s.feed(&msg(0x0F, vec![])).expect("reset");
        }
        failed
    };
    {
        let _stalled = trail.pause();
        let (mut k1, tag, code) = rig.logon("127.0.0.1", "k1", "pw");
        assert_eq!((tag, code.as_deref()), (SUCCESS, None), "realm 1's key administrator logs on");
        // Realm 1's administrator, refused on a new realm each time: every
        // refusal is on the record, and none is a reason to refuse the next.
        for n in 100..164u32 {
            let answered = run(&mut k1, &format!("ROTATE KEYS FOR REALM {n}"));
            assert_eq!(
                answered.as_deref(),
                Some(FORBIDDEN),
                "realm 1's administrator's refusal naming realm {n} was answered {answered:?}: naming a new \
                 realm made every refusal its interval's first, a record of its own, so counting them stopped \
                 nothing and its share filled"
            );
        }
        // Realm 2's administrator, also bound to no graph, logs on and is
        // answered on its own realm as it would have been.
        let (mut k2, tag, code) = rig.logon("127.0.0.1", "k2", "pw");
        assert_eq!(
            (tag, code.as_deref()),
            (SUCCESS, None),
            "realm 2's administrator's LOGON was refused after realm 1's flooded: both were charged to the \
             share every session bound to no graph takes"
        );
        assert_eq!(
            run(&mut k2, "ROTATE KEYS FOR REALM 2").as_deref(),
            Some(FORBIDDEN),
            "realm 2's administrative statement was refused for want of room realm 1 used"
        );
        assert!(trail.available(), "realm 1's refusals made the trail refuse every tenant");
    }
    trail.close();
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
