//! Hostile-input tests for the wire decoder.
//!
//! Everything here is reachable by an UNAUTHENTICATED client from a single TCP
//! connection, which is what separates these from the conformance tests in
//! `wire.rs`: a bug here is not a wrong answer, it is a dead process.
//!
//! The decoder was already careful about the failure most hand-written codecs
//! get wrong — it never pre-allocates from a length prefix it has not yet
//! consumed (`take()` is bounds-checked first, and `list` caps its capacity
//! hint at 1024). What it had no defence against was DEPTH, because PackStream
//! spends one byte per nesting level.
//!
//! Then the authenticating session's, from HELLO to LOGOFF: the
//! `bolt_logon` fuzz target's invariants (`support/logon.rs`), over the
//! seeds the target starts from and over near misses of the credential. The
//! last section is what a client hands back to resume from, a bookmark or a
//! change feed's cursor: the `bookmark_open` target's rules
//! (`support/bookmark.rs`), over its seeds and their near misses.

use engram_bolt::packstream::{Decoder, MAX_DEPTH, PackError};

/// The authenticating session the `bolt_logon` fuzz target drives, and its
/// invariants: one file, which the target includes by path.
#[path = "support/logon.rs"]
mod logon;

/// The openers the `bookmark_open` fuzz target drives, and their rules: one
/// file, which the target includes by path.
#[path = "support/bookmark.rs"]
mod bookmark;

/// `0x91` is "a list of one". Repeated, each byte opens another container.
const TINY_LIST: u8 = 0x91;
/// `0xB1` is "a structure with one field"; the tag byte follows.
const TINY_STRUCT: u8 = 0xB1;

/// Nesting at the limit still decodes — the guard must not break real messages.
///
/// A driver's deepest realistic value is a path of nodes carrying property
/// maps, around five levels. Proving the boundary itself works is what makes
/// the refusal below a limit rather than a wall in an arbitrary place.
#[test]
fn nesting_at_the_limit_is_accepted() {
    // MAX_DEPTH containers, then a scalar. `decode` opens one level per list,
    // so this is exactly at the boundary.
    let mut bytes = vec![TINY_LIST; MAX_DEPTH as usize];
    bytes.push(0x00); // Int(0) — the innermost scalar
    let got = Decoder::new(&bytes).decode();
    assert!(
        got.is_ok(),
        "nesting AT the limit must decode, else the limit is really limit-1: {got:?}"
    );
}

/// One level past the limit is refused BY NAME.
///
/// The refusal must be `TooDeep`, not a generic parse failure: an operator
/// reading a log has to be able to tell a driver sending something unusual from
/// someone probing for a stack overflow.
#[test]
fn nesting_past_the_limit_is_refused_by_name() {
    let mut bytes = vec![TINY_LIST; MAX_DEPTH as usize + 1];
    bytes.push(0x00);
    match Decoder::new(&bytes).decode() {
        Err(PackError::TooDeep { limit, .. }) => assert_eq!(limit, MAX_DEPTH),
        other => panic!("expected TooDeep, got {other:?}"),
    }
}

/// The actual attack: a large message of pure nesting.
///
/// THIS IS THE CANARY FOR THE FIX. Before the depth limit, 64 KiB of `0x91`
/// produced 65,536 stack frames and aborted the process — so this test could
/// not have been written as a `Result` check at all, because there was no
/// `Err` to observe. That it now returns an error rather than killing the test
/// runner IS the assertion.
#[test]
fn a_64kib_nesting_bomb_returns_an_error_instead_of_aborting() {
    let bytes = vec![TINY_LIST; 64 * 1024];
    let got = Decoder::new(&bytes).decode();
    assert!(
        matches!(got, Err(PackError::TooDeep { .. })),
        "a nesting bomb must be refused, not survived by luck: {got:?}"
    );
}

/// Structures nest through a different arm than lists, so they get their own
/// bomb — a limit wired into `list` but not `struct` is a limit with a hole,
/// and both arms are one byte per level.
#[test]
fn a_structure_nesting_bomb_is_refused() {
    // Each level is `0xB1 <tag>`: two bytes, one level.
    let mut bytes = Vec::new();
    for _ in 0..(MAX_DEPTH as usize + 8) {
        bytes.push(TINY_STRUCT);
        bytes.push(0x4E); // an arbitrary tag
    }
    bytes.push(0x00);
    let got = Decoder::new(&bytes).decode();
    assert!(
        matches!(got, Err(PackError::TooDeep { .. })),
        "structure nesting must be bounded too: {got:?}"
    );
}

/// Maps are the third recursive arm. Same reasoning.
#[test]
fn a_map_nesting_bomb_is_refused() {
    // `0xA1` is a one-entry map; the key must be a string, so `0x81 'k'`.
    let mut bytes = Vec::new();
    for _ in 0..(MAX_DEPTH as usize + 8) {
        bytes.push(0xA1);
        bytes.push(0x81);
        bytes.push(b'k');
    }
    bytes.push(0x00);
    let got = Decoder::new(&bytes).decode();
    assert!(
        matches!(got, Err(PackError::TooDeep { .. })),
        "map nesting must be bounded too: {got:?}"
    );
}

/// Depth is per-decode, not per-decoder: decoding many shallow values in
/// sequence must not accumulate toward the limit.
///
/// This is the regression that a naive `self.depth += 1` with an early return
/// on error would introduce — the decrement is skipped on the error path and
/// the decoder is poisoned for every later message on that connection.
#[test]
fn depth_does_not_leak_across_sibling_values() {
    // A list of many one-element lists: siblings, each opening and closing.
    let mut bytes = vec![0xD4, 200]; // list, 200 items
    for _ in 0..200 {
        bytes.push(TINY_LIST);
        bytes.push(0x00);
    }
    let got = Decoder::new(&bytes).decode();
    assert!(
        got.is_ok(),
        "200 SIBLING containers are depth 2, not depth 200: {got:?}"
    );
}

/// A refused deep value must not poison the decoder for subsequent reads.
#[test]
fn depth_is_restored_after_a_refusal() {
    let mut deep = vec![TINY_LIST; MAX_DEPTH as usize + 1];
    deep.push(0x00);
    let mut d = Decoder::new(&deep);
    assert!(matches!(d.decode(), Err(PackError::TooDeep { .. })));

    // A fresh, shallow message on a fresh decoder must be unaffected — the
    // counter is per-decoder, and this proves the unwind path restored it.
    let shallow = [TINY_LIST, 0x00];
    assert!(
        Decoder::new(&shallow).decode().is_ok(),
        "a shallow value must still decode after a deep one was refused"
    );
}

/// Truncation still reports truncation, not depth.
///
/// The guard sits in front of the recursion, so it is the kind of change that
/// can start swallowing other errors. This pins that it does not.
#[test]
fn truncation_is_still_reported_as_truncation() {
    let bytes = [TINY_LIST, TINY_LIST]; // opens two lists, never supplies a scalar
    match Decoder::new(&bytes).decode() {
        Err(PackError::Truncated { .. }) => {}
        other => panic!("expected Truncated, got {other:?}"),
    }
}

/// A message nested too deeply is answered by name before its connection
/// closes (the owner's decision of 2026-10-17, item 68). The message was read
/// whole, so the stream is intact and the session can say what it refused —
/// a FAILURE, `Neo.ClientError.Request.Invalid`, naming the depth limit — as
/// it says it of a message past its value cap. It then closes: the peer sent
/// what no driver sends. Before, the session gave up on the stream with the
/// error alone, and its client saw a closed connection. Before
/// authentication and after it, through each of the three arms that nest.
#[test]
fn a_message_nested_too_deeply_is_answered_by_name_before_the_close() {
    use engram_bolt::{BoltServer, Pack};
    use engram_cypher::Value;
    use std::collections::BTreeMap;

    const V54: [u8; 20] = [0x60, 0x60, 0xB0, 0x17, 0, 0, 4, 5, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];
    /// `payload`, chunked and ended.
    fn framed(payload: &[u8]) -> Vec<u8> {
        let mut out = Vec::new();
        for chunk in payload.chunks(0xFFFF) {
            out.extend_from_slice(&(chunk.len() as u16).to_be_bytes());
            out.extend_from_slice(chunk);
        }
        out.extend_from_slice(&[0, 0]);
        out
    }
    fn msg(tag: u8, fields: Vec<Pack>) -> Vec<u8> {
        let mut payload = Vec::new();
        engram_bolt::packstream::encode_struct(tag, &fields, &mut payload).expect("encode");
        framed(&payload)
    }
    /// The containers of `arm`, nested past the limit, around an integer.
    fn bomb(arm: &str) -> Vec<u8> {
        let mut bytes = Vec::new();
        for _ in 0..(MAX_DEPTH as usize + 8) {
            match arm {
                "list" => bytes.push(TINY_LIST),
                "structure" => bytes.extend_from_slice(&[TINY_STRUCT, 0x4E]),
                _ => bytes.extend_from_slice(&[0xA1, 0x81, b'k']),
            }
        }
        bytes.push(0x00);
        bytes
    }
    /// A HELLO whose extras carry `value` under `p`.
    fn hello_carrying(value: &[u8]) -> Vec<u8> {
        let mut payload = vec![0xB1, 0x01, 0xA1, 0x81, b'p'];
        payload.extend_from_slice(value);
        framed(&payload)
    }
    /// A RUN of `RETURN 1` whose parameters carry `value` under `p`.
    fn run_carrying(value: &[u8]) -> Vec<u8> {
        let mut payload = vec![0xB3, 0x10, 0x88];
        payload.extend_from_slice(b"RETURN 1");
        payload.extend_from_slice(&[0xA1, 0x81, b'p']);
        payload.extend_from_slice(value);
        payload.push(0xA0);
        framed(&payload)
    }
    /// The one reply in `out`: its tag, code and message.
    fn reply(out: &[u8]) -> (u8, String, String) {
        assert!(out.len() > 2, "no reply: {out:02X?}");
        let size = usize::from(u16::from_be_bytes([out[0], out[1]]));
        let Ok(Pack::Struct { tag, fields }) = Decoder::new(&out[2..2 + size]).decode() else {
            panic!("an undecodable reply: {out:02X?}");
        };
        let meta = match fields.into_iter().next().map(Pack::into_value) {
            Some(Ok(Value::Map(m))) => m,
            _ => BTreeMap::new(),
        };
        let text = |k: &str| match meta.get(k) {
            Some(Value::Str(s)) => s.clone(),
            _ => String::new(),
        };
        (tag, text("code"), text("message"))
    }
    let empty = || Pack::Value(Value::Map(BTreeMap::new()));
    for arm in ["list", "structure", "map"] {
        for authenticated in [false, true] {
            let case = format!("a {arm} bomb {}", if authenticated { "in a RUN after LOGON" } else { "in HELLO" });
            let mut s = BoltServer::new(engram_graph::Graph::new(
                engram_store::Store::new(),
                engram_key::Realm(1),
                engram_key::Namespace(1),
            ));
            s.feed(&V54).expect("handshake");
            let sent = if authenticated {
                s.feed(&msg(0x01, vec![empty()])).expect("hello");
                let none = Value::Map([("scheme".to_string(), Value::Str("none".into()))].into_iter().collect());
                let out = s.feed(&msg(0x6A, vec![Pack::Value(none)])).expect("logon");
                assert_eq!(reply(&out).0, 0x70, "{case}: the LOGON");
                run_carrying(&bomb(arm))
            } else {
                hello_carrying(&bomb(arm))
            };
            match s.feed(&sent) {
                Ok(out) => {
                    let (tag, code, said) = reply(&out);
                    assert_eq!(tag, 0x7F, "{case}: {out:02X?}");
                    assert_eq!(code, "Neo.ClientError.Request.Invalid", "{case}");
                    assert!(
                        said.contains(&format!("nesting deeper than {MAX_DEPTH}")),
                        "{case}: the FAILURE does not name the depth limit: {said}"
                    );
                    assert!(s.closed(), "{case}: the session carried on after a message no driver sends");
                }
                Err(e) => panic!("{case} was refused with no answer, its client left a bare close: {e}"),
            }
        }
    }
}

/// A value cap counts every item and refuses the first past it, before it is
/// built (remediation plan M6). A byte is a value — `0x01` is `Int(1)` — so
/// a byte cap alone lets a message of N bytes decode to N values.
#[test]
fn a_value_cap_refuses_the_value_past_it_before_building_it() {
    // A list of 255 one-byte integers: the list and its items, 256 values.
    let mut bytes = vec![0xD4, 0xFF];
    bytes.extend(std::iter::repeat_n(0x01u8, 255));
    assert!(Decoder::new(&bytes).with_value_cap(256).decode().is_ok(), "at the cap");
    match Decoder::new(&bytes).with_value_cap(255).decode() {
        Err(PackError::TooManyValues { limit: 255, at }) => {
            assert_eq!(at, bytes.len() - 1, "refused at the value past the cap")
        }
        other => panic!("expected TooManyValues, got {other:?}"),
    }
    // Map keys are values too.
    let map = [0xA2, 0x81, b'a', 0x01, 0x81, b'b', 0x02];
    assert!(Decoder::new(&map).with_value_cap(5).decode().is_ok());
    assert!(matches!(
        Decoder::new(&map).with_value_cap(4).decode(),
        Err(PackError::TooManyValues { limit: 4, .. })
    ));
    // Without a cap, nothing is counted.
    assert!(Decoder::new(&bytes).decode().is_ok());
}

// ─── An authenticating session, from fuzzed input (remediation plan V2) ────

/// The modes the near misses below are tried in: inline in pieces of 32 and
/// of 3, verified off the session's thread, and Bolt 5.0's HELLO, inline and
/// off the thread.
fn logon_modes() -> [logon::Mode; 5] {
    let inline = logon::Mode {
        piece: 32,
        deferred: false,
        legacy: false,
        unattempted: false,
    };
    [
        inline,
        logon::Mode { piece: 3, ..inline },
        logon::Mode { deferred: true, ..inline },
        logon::Mode { legacy: true, ..inline },
        logon::Mode {
            piece: 7,
            deferred: true,
            legacy: true,
            unattempted: false,
        },
    ]
}

/// A credential, as the pairs of a LOGON's auth map or of a Bolt 5.0 HELLO's
/// extras, and whether the session must authenticate on it.
type Credential = (&'static str, Vec<(&'static str, engram_cypher::Value)>, bool);

/// The account's credential, and its near misses.
fn credentials() -> Vec<Credential> {
    use engram_cypher::Value;
    use logon::{PASSWORD, PRINCIPAL, basic, text};
    let with = |pairs: &[(&'static str, Value)]| pairs.to_vec();
    let basic_with = |credentials: Value| {
        with(&[("scheme", text("basic")), ("principal", text(PRINCIPAL)), ("credentials", credentials)])
    };
    let bytes = Value::List(PASSWORD.bytes().map(|b| Value::Int(i64::from(b))).collect::<Vec<_>>().into());
    let mut extra = basic(PRINCIPAL, PASSWORD);
    extra.extend([("realm", Value::Int(1)), ("user_agent", text("engram-test/1"))]);
    vec![
        ("the credential", basic(PRINCIPAL, PASSWORD), true),
        ("the credential beside other keys", extra, true),
        ("a wrong password", basic(PRINCIPAL, "correct horse batter"), false),
        ("the password and a space", basic(PRINCIPAL, &format!("{PASSWORD} ")), false),
        ("the password and a NUL", basic(PRINCIPAL, &format!("{PASSWORD}\0")), false),
        ("the password capitalised", basic(PRINCIPAL, "Correct horse battery"), false),
        ("an empty password", basic(PRINCIPAL, ""), false),
        ("the principal capitalised", basic("Alice", PASSWORD), false),
        ("the principal and a NUL", basic("alice\0", PASSWORD), false),
        ("an empty principal", basic("", PASSWORD), false),
        ("the principal and the password swapped", basic(PASSWORD, PRINCIPAL), false),
        (
            "the scheme capitalised",
            with(&[("scheme", text("Basic")), ("principal", text(PRINCIPAL)), ("credentials", text(PASSWORD))]),
            false,
        ),
        ("no scheme", with(&[("principal", text(PRINCIPAL)), ("credentials", text(PASSWORD))]), false),
        (
            "the bearer scheme",
            with(&[("scheme", text("bearer")), ("principal", text(PRINCIPAL)), ("credentials", text(PASSWORD))]),
            false,
        ),
        ("the password as a list of its bytes", basic_with(bytes), false),
        ("the password as a number", basic_with(Value::Int(0)), false),
        (
            "the password inside a map",
            basic_with(Value::Map([("password".to_string(), text(PASSWORD))].into_iter().collect())),
            false,
        ),
        (
            "the principal inside a list",
            with(&[
                ("scheme", text("basic")),
                ("principal", Value::List(vec![text(PRINCIPAL)].into())),
                ("credentials", text(PASSWORD)),
            ]),
            false,
        ),
    ]
}

/// A one-field message whose map is written pair by pair, so that a key may
/// appear twice: what a client can send and a map cannot hold.
fn message_with_pairs(tag: u8, pairs: &[(&str, &str)]) -> Vec<u8> {
    let mut payload = vec![0xB1, tag, 0xA0 | pairs.len() as u8];
    for (k, v) in pairs {
        for s in [k, v] {
            engram_bolt::encode_value(&engram_cypher::Value::Str(s.to_string()), &mut payload).expect("encode");
        }
    }
    let mut out = (payload.len() as u16).to_be_bytes().to_vec();
    out.extend_from_slice(&payload);
    out.extend_from_slice(&[0, 0]);
    out
}

/// What a client sends to present a credential in `mode`: on 6.0 a HELLO,
/// `auth`, a statement, a LOGOFF and a statement after it; on 5.0
/// `hello_carrying` and a statement.
fn presenting(mode: logon::Mode, auth: Vec<u8>, hello_carrying: Vec<u8>) -> Vec<u8> {
    let agent = [("user_agent", logon::text("engram-test/1"))];
    let messages = if mode.legacy {
        vec![hello_carrying, logon::run_and_pull("RETURN 1")]
    } else {
        vec![
            logon::hello(&agent),
            auth,
            logon::run_and_pull("RETURN 1"),
            logon::logoff(),
            logon::run_and_pull("RETURN 1"),
        ]
    };
    logon::input(mode, &messages)
}

/// The `bolt_logon` fuzz target's invariants (`support/logon.rs`) over every
/// input it starts from, and over near misses of the credential in each mode
/// it sets: no session authenticates without exactly the account's
/// credential, none tells an unauthenticated peer more than the protocol's
/// own keys, none runs a statement before LOGON, and none answers anything
/// before LOGON with a SUCCESS but a Bolt 6.0 HELLO. Each seed and each case
/// that authenticates must also be sent its rows, so the rule is not held
/// vacuously by a session that never gets past LOGON; and what the rules read
/// must have been decoded, so they are not held vacuously by answers that
/// came back empty.
#[test]
fn a_fuzzed_logon_never_authenticates_without_the_credential() {
    use logon::{PASSWORD, PRINCIPAL};
    for seed in logon::seeds() {
        let got = logon::run(&seed.input).unwrap_or_else(|why| panic!("seed {}: {why}", seed.name));
        assert_eq!(got.authenticated, seed.authenticates, "seed {}", seed.name);
        if seed.authenticates {
            assert!(got.rows > 0, "seed {} authenticates and is sent no row", seed.name);
        }
        if seed.name == "a-logon-then-reads-writes-and-a-logoff" {
            // HELLO's keys and LOGON's, the serving hint the rig installs
            // among them, and a RUN's `fields`, each read off the wire.
            for key in logon::BEFORE_AUTHENTICATION {
                assert!(got.hello_keys.contains(key), "HELLO's SUCCESS was read without `{key}`: {:?}", got.hello_keys);
            }
            assert!(
                got.logon_keys.contains(engram_bolt::SERVING_KEY),
                "LOGON's SUCCESS was read without the serving hint: {:?}",
                got.logon_keys
            );
            assert!(got.fields_seen, "no RUN's SUCCESS was read with its `fields`");
        }
    }
    let wrong = "correct horse batter";
    for mode in logon_modes() {
        for (what, pairs, authenticates) in credentials() {
            let auth = logon::logon(logon::map(&pairs));
            let mut extras = pairs.clone();
            extras.push(("user_agent", logon::text("engram-test/1")));
            let input = presenting(mode, auth, logon::hello(&extras));
            let got = logon::run(&input).unwrap_or_else(|why| panic!("{what}, {mode:?}: {why}"));
            assert_eq!(got.authenticated, authenticates, "{what}, {mode:?}");
            assert!(!authenticates || got.rows > 0, "{what}, {mode:?}: authenticated and sent no row");
        }
        // A key twice: whichever the decoder keeps, the session and the
        // invariants read the one map it builds, so neither order lets a
        // wrong password through.
        for (what, pairs) in [
            ("the right password, then a wrong one", [("credentials", PASSWORD), ("credentials", wrong)]),
            ("a wrong password, then the right one", [("credentials", wrong), ("credentials", PASSWORD)]),
        ] {
            let mut all = vec![("scheme", "basic"), ("principal", PRINCIPAL)];
            all.extend(pairs);
            let input = presenting(mode, message_with_pairs(0x6A, &all), message_with_pairs(0x01, &all));
            let got = logon::run(&input).unwrap_or_else(|why| panic!("{what}, {mode:?}: {why}"));
            assert!(!got.authenticated || got.rows > 0, "{what}, {mode:?}: authenticated and sent no row");
        }
        // Two auth maps: the session reads the first.
        let two = |first: &str, second: &str| {
            logon::message(
                0x6A,
                &[logon::map(&logon::basic(PRINCIPAL, first)), logon::map(&logon::basic(PRINCIPAL, second))],
            )
        };
        if !mode.legacy {
            for (what, auth, authenticates) in [
                ("a wrong map, then the right one", two(wrong, PASSWORD), false),
                ("the right map, then a wrong one", two(PASSWORD, wrong), true),
            ] {
                let got = logon::run(&presenting(mode, auth, Vec::new()))
                    .unwrap_or_else(|why| panic!("{what}, {mode:?}: {why}"));
                assert_eq!(got.authenticated, authenticates, "{what}, {mode:?}");
                assert!(!authenticates || got.rows > 0, "{what}, {mode:?}: authenticated and sent no row");
            }
        }
    }
    // Nothing is free to verify: the credential too is refused, as
    // transient.
    let busy = logon::Mode {
        piece: 32,
        deferred: true,
        legacy: false,
        unattempted: true,
    };
    let auth = logon::logon(logon::map(&logon::basic(PRINCIPAL, PASSWORD)));
    let got = logon::run(&presenting(busy, auth, Vec::new())).expect("the invariants hold");
    assert!(!got.authenticated);
}

/// The invariants find what they are for. With an authenticator that takes
/// any password for the account, the LOGON accepting any password, the
/// seeds that present a wrong one authenticate, and the rule says so by
/// name. A rule that could not fail would pass the test above as well.
#[test]
fn the_logon_invariants_fire_on_a_session_that_accepts_any_password() {
    use engram_authz::{AuthError, AuthMethod, Authenticator, Credentials, Principal, PrincipalParts};
    use engram_key::Realm;

    struct AnyPassword;
    impl Authenticator for AnyPassword {
        fn accepts(&self, c: &Credentials<'_>) -> bool {
            matches!(c, Credentials::Basic { .. })
        }
        fn authenticate(&self, c: &Credentials<'_>, now_ms: u64) -> Result<Principal, AuthError> {
            let Credentials::Basic { principal, .. } = *c else {
                return Err(AuthError::Unauthenticated);
            };
            Ok(Principal::new(PrincipalParts {
                subject: principal.into(),
                issuer: "local".into(),
                realms: [Realm(1)].into_iter().collect(),
                roles: ["reader", "writer"].into_iter().map(String::from).collect(),
                authenticated_at_ms: now_ms,
                method: Some(AuthMethod::Local),
                ..PrincipalParts::default()
            }))
        }
    }

    let seeds = logon::seeds();
    for name in ["a-wrong-password", "a-bolt-5-0-hello-with-an-empty-password"] {
        let seed = seeds.iter().find(|s| s.name == name).expect("the seed");
        let why = logon::run_with(&seed.input, std::sync::Arc::new(AnyPassword)).expect_err(name);
        assert!(why.contains("authenticated without the credential"), "{name}: {why}");
    }
}

/// Where the `bolt_logon` target's seeds are committed.
fn bolt_logon_corpus() -> std::path::PathBuf {
    std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../fuzz/corpus/bolt_logon")
}

/// The seeds the fuzzer starts from are the `.seed` files committed in
/// `fuzz/corpus/bolt_logon`, and the test above replays `logon::seeds()`:
/// the two are one set, name for name and byte for byte. Otherwise a change
/// to the seeds, the rig or the encoder would leave the fuzzer starting from
/// inputs that nothing here replays.
#[test]
fn the_committed_bolt_logon_seeds_are_the_ones_replayed_here() {
    use std::collections::{BTreeMap, BTreeSet};
    let mut committed = BTreeMap::new();
    for entry in std::fs::read_dir(bolt_logon_corpus()).expect("read the corpus").flatten() {
        let path = entry.path();
        if path.extension().is_some_and(|e| e == "seed") {
            let name = path.file_stem().and_then(|s| s.to_str()).unwrap_or_default().to_string();
            committed.insert(name, std::fs::read(&path).expect("read a seed"));
        }
    }
    let replayed: BTreeMap<String, Vec<u8>> = logon::seeds().into_iter().map(|s| (s.name.to_string(), s.input)).collect();
    let names: BTreeSet<&String> = committed.keys().chain(replayed.keys()).collect();
    let differ: Vec<&String> = names.into_iter().filter(|n| committed.get(*n) != replayed.get(*n)).collect();
    assert!(
        differ.is_empty(),
        "fuzz/corpus/bolt_logon and logon::seeds() disagree on {differ:?}; rewrite the corpus with \
         `cargo test -p engram-bolt --test hostile -- --ignored write_the_bolt_logon_fuzz_seeds`"
    );
}

/// Writes `fuzz/corpus/bolt_logon/*.seed` from the seeds above, and removes
/// any `.seed` there it no longer writes. Run it when they change:
/// `cargo test -p engram-bolt --test hostile -- --ignored write_the_bolt_logon_fuzz_seeds`.
#[test]
#[ignore = "writes the fuzz corpus's seeds into the source tree"]
fn write_the_bolt_logon_fuzz_seeds() {
    let dir = bolt_logon_corpus();
    std::fs::create_dir_all(&dir).expect("the corpus directory");
    let seeds = logon::seeds();
    for entry in std::fs::read_dir(&dir).expect("read the corpus").flatten() {
        let path = entry.path();
        let stem = path.file_stem().and_then(|s| s.to_str()).unwrap_or_default();
        if path.extension().is_some_and(|e| e == "seed") && !seeds.iter().any(|s| s.name == stem) {
            std::fs::remove_file(&path).expect("remove a seed no longer written");
        }
    }
    for seed in &seeds {
        std::fs::write(dir.join(format!("{}.seed", seed.name)), &seed.input).expect("write a seed");
    }
}

// ─── A bookmark or a cursor, from fuzzed input (remediation plan V3) ───────

/// A seed of the `bookmark_open` target: its file name without `.seed`, its
/// bytes, and in how many realms or graphs it opens.
struct BookmarkSeed {
    name: &'static str,
    bytes: Vec<u8>,
    opens: bookmark::Outcome,
}

/// Every seed: a bookmark of each generation, a cursor of each, and one of
/// each spelt out as a client sends it.
fn bookmark_seeds() -> Vec<BookmarkSeed> {
    use bookmark::{AS_BOOKMARK, AS_CURSOR, AS_TEXT, Outcome, generations, hexed};
    use engram_bolt::session::{BOOKMARK_PREFIX, CURSOR_PREFIX};
    use engram_key::{Namespace, Realm};
    let [older, current] = generations();
    let as_bookmark = Outcome {
        bookmarks: 1,
        cursors: 0,
    };
    let as_cursor = Outcome {
        bookmarks: 0,
        cursors: 1,
    };
    let seed = |name, how: u8, bytes: &[u8], opens| BookmarkSeed {
        name,
        bytes: [&[how][..], bytes].concat(),
        opens,
    };
    vec![
        seed("a-bookmark-of-an-older-generation", AS_BOOKMARK, &older.seal(Realm(1), 1_000), as_bookmark),
        seed("a-bookmark-of-the-current-generation", AS_BOOKMARK, &current.seal(Realm(2), 123_456_789), as_bookmark),
        seed(
            "a-bookmark-as-a-client-sends-it",
            AS_TEXT,
            hexed(BOOKMARK_PREFIX, &current.seal(Realm(1), 42)).as_bytes(),
            as_bookmark,
        ),
        seed("a-cursor-of-an-older-generation", AS_CURSOR, &older.seal_cursor(Realm(1), Namespace(2), 1_000, 3), as_cursor),
        seed(
            "a-cursor-as-a-client-sends-it",
            AS_TEXT,
            hexed(CURSOR_PREFIX, &current.seal_cursor(Realm(2), Namespace(1), 5_000, 0)).as_bytes(),
            as_cursor,
        ),
    ]
}

/// What a client hands back to resume from is its own string (remediation
/// plan V3). Every seed opens exactly once, as what it is; and none of its
/// near misses opens at all, nor breaks the `bookmark_open` target's rules
/// (`support/bookmark.rs`): its generation relabelled as the other live one
/// or one that is not, each part of it with a bit flipped, a byte cut or
/// added, spelt in upper case, under an earlier format's prefix or the other
/// kind's, sealed for another realm or another namespace than it is opened
/// in, nothing behind the prefix, and the empty string.
#[test]
fn a_crafted_bookmark_is_refused_never_a_panic() {
    use bookmark::{AS_TEXT, Outcome, bookmark_open, generations, hexed};
    use engram_bolt::session::{BOOKMARK_PREFIX, CURSOR_PREFIX};
    use engram_key::{Namespace, Realm};
    for seed in bookmark_seeds() {
        let got = bookmark_open(&seed.bytes).unwrap_or_else(|why| panic!("seed {}: {why}", seed.name));
        assert_eq!(got, seed.opens, "seed {}", seed.name);
    }
    let [older, _] = generations();
    let text = |s: &str| [&[AS_TEXT][..], s.as_bytes()].concat();
    let bookmark = older.seal(Realm(1), 1_000);
    let cursor = older.seal_cursor(Realm(1), Namespace(2), 1_000, 3);
    let mut misses: Vec<(String, Vec<u8>)> = Vec::new();
    for (kind, prefix, bytes) in [("bookmark", BOOKMARK_PREFIX, &bookmark[..]), ("cursor", CURSOR_PREFIX, &cursor[..])] {
        let spelt = hexed(prefix, bytes);
        for epoch in [2u32, 0, 7, u32::MAX] {
            let mut relabelled = bytes.to_vec();
            relabelled[1..5].copy_from_slice(&epoch.to_be_bytes());
            misses.push((format!("a {kind} relabelled as generation {epoch}"), text(&hexed(prefix, &relabelled))));
        }
        for (part, at) in [("version", 0), ("generation", 4), ("nonce", 10), ("sealed point", 18), ("tag", bytes.len() - 1)] {
            let mut flipped = bytes.to_vec();
            flipped[at] ^= 0x01;
            misses.push((format!("a {kind} with a bit of its {part} flipped"), text(&hexed(prefix, &flipped))));
        }
        misses.push((format!("a {kind} a byte short"), text(&hexed(prefix, &bytes[..bytes.len() - 1]))));
        misses.push((format!("a {kind} and a byte"), text(&hexed(prefix, &[bytes, &[0]].concat()))));
        misses.push((format!("a {kind} a digit short"), text(&spelt[..spelt.len() - 1])));
        misses.push((format!("a {kind} in upper case"), text(&format!("{prefix}{}", spelt[prefix.len()..].to_uppercase()))));
        misses.push((format!("a {kind}'s prefix in upper case"), text(&spelt.to_uppercase())));
        misses.push((format!("a {kind} and a space"), text(&format!("{spelt} "))));
        misses.push((format!("a {kind}'s prefix alone"), text(prefix)));
    }
    let digits = &hexed(BOOKMARK_PREFIX, &bookmark)[BOOKMARK_PREFIX.len()..];
    misses.push(("a bookmark under the plain clock's prefix".into(), text(&format!("eg:{digits}"))));
    misses.push(("a bookmark under the nonce stream's prefix".into(), text(&format!("eg2:{digits}"))));
    misses.push(("a bookmark under the cursor's prefix".into(), text(&format!("{CURSOR_PREFIX}{digits}"))));
    let cursor_digits = &hexed(CURSOR_PREFIX, &cursor)[CURSOR_PREFIX.len()..];
    misses.push(("a cursor under the bookmark's prefix".into(), text(&format!("{BOOKMARK_PREFIX}{cursor_digits}"))));
    // Sealed for a realm and a namespace none of the openers asks for.
    misses.push(("a bookmark of another realm".into(), text(&hexed(BOOKMARK_PREFIX, &older.seal(Realm(3), 1_000)))));
    misses.push((
        "a cursor of another namespace".into(),
        text(&hexed(CURSOR_PREFIX, &older.seal_cursor(Realm(2), Namespace(2), 1_000, 3))),
    ));
    misses.push(("the empty string".into(), text("")));
    for (what, input) in misses {
        let got = bookmark_open(&input).unwrap_or_else(|why| panic!("{what}: {why}"));
        assert_eq!(got, Outcome::default(), "{what}");
    }
}

/// Where the `bookmark_open` target's seeds are committed.
fn bookmark_corpus() -> std::path::PathBuf {
    std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../fuzz/corpus/bookmark_open")
}

/// The seeds the fuzzer starts from are the `.seed` files committed in
/// `fuzz/corpus/bookmark_open`, and the test above replays
/// `bookmark_seeds()`: the two are one set, name for name and byte for byte,
/// and the target runs the rules they are held to here.
#[test]
fn the_committed_bookmark_seeds_are_the_ones_replayed_here() {
    use std::collections::{BTreeMap, BTreeSet};
    let mut committed = BTreeMap::new();
    if let Ok(entries) = std::fs::read_dir(bookmark_corpus()) {
        for path in entries.flatten().map(|e| e.path()) {
            if path.extension().is_some_and(|e| e == "seed") {
                let name = path.file_stem().and_then(|s| s.to_str()).unwrap_or_default().to_string();
                committed.insert(name, std::fs::read(&path).expect("read a seed"));
            }
        }
    }
    let replayed: BTreeMap<String, Vec<u8>> =
        bookmark_seeds().into_iter().map(|s| (s.name.to_string(), s.bytes)).collect();
    let names: BTreeSet<&String> = committed.keys().chain(replayed.keys()).collect();
    let differ: Vec<&String> = names.into_iter().filter(|n| committed.get(*n) != replayed.get(*n)).collect();
    assert!(
        differ.is_empty(),
        "fuzz/corpus/bookmark_open and bookmark_seeds() disagree on {differ:?}; rewrite the corpus with \
         `cargo test -p engram-bolt --test hostile -- --ignored write_the_bookmark_fuzz_seeds`"
    );
    let source = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../fuzz/fuzz_targets/bookmark_open.rs");
    let text = std::fs::read_to_string(&source).expect("the target's source");
    assert!(
        text.contains("crates/engram-bolt/tests/support/bookmark.rs") && text.contains("bookmark::bookmark_open("),
        "{} does not run bookmark::bookmark_open, the rules its seeds are held to here",
        source.display()
    );
}

/// Writes `fuzz/corpus/bookmark_open/*.seed` from the seeds above, and
/// removes any `.seed` there it no longer writes. Run it when they change:
/// `cargo test -p engram-bolt --test hostile -- --ignored write_the_bookmark_fuzz_seeds`.
#[test]
#[ignore = "writes the fuzz corpus's seeds into the source tree"]
fn write_the_bookmark_fuzz_seeds() {
    let dir = bookmark_corpus();
    std::fs::create_dir_all(&dir).expect("the corpus directory");
    let seeds = bookmark_seeds();
    for entry in std::fs::read_dir(&dir).expect("read the corpus").flatten() {
        let path = entry.path();
        let stem = path.file_stem().and_then(|s| s.to_str()).unwrap_or_default();
        if path.extension().is_some_and(|e| e == "seed") && !seeds.iter().any(|s| s.name == stem) {
            std::fs::remove_file(&path).expect("remove a seed no longer written");
        }
    }
    for seed in &seeds {
        std::fs::write(dir.join(format!("{}.seed", seed.name)), &seed.bytes).expect("write a seed");
    }
}
