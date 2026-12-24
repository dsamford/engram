#![allow(clippy::disallowed_methods)]
//! The rest of the hostile cases, over a real socket against a started
//! server (remediation plan V13): the wire decoder's nesting bombs, the caps
//! a session is held to before LOGON, after it and after LOGOFF, and what
//! waits for a LOGON's verdict.
//! `engram-bolt` holds them sans-io; `the_hostile_session_cases_hold_over_a_real_socket`
//! holds the authenticating session's own cases the same way. Each hostile
//! case is refused by name, and a control client that logged on before it
//! keeps being served.
//!
//! A refusal has its name where the server gives one. A message read whole
//! and refused as it decodes is answered with a FAILURE that names what was
//! refused. One nested past the depth limit is answered so too, and then the
//! server drops the connection, as it drops one whose bytes it cannot follow
//! — a message past its byte cap, which the client may still be writing —
//! with no answer: each drop is counted as a wire refusal and not a panic,
//! and the refusal is named in the server's log line to the operator. The
//! server writes that line for its first five wire refusals and every
//! thousandth, so this binary makes no more than five.
//!
//! Ported here, by the name each has in `engram-bolt`:
//! - `hostile.rs`:
//!   - `nesting_at_the_limit_is_accepted` and `nesting_past_the_limit_is_refused_by_name`,
//!     before authentication, and at the limit after it;
//!   - `a_structure_nesting_bomb_is_refused` and `a_map_nesting_bomb_is_refused`, before
//!     authentication;
//!   - `a_64kib_nesting_bomb_returns_an_error_instead_of_aborting`, after authentication:
//!     before it, a message that large is refused at the byte cap and never decoded,
//!     which `the_hostile_session_cases_hold_over_a_real_socket` holds;
//!   - `depth_does_not_leak_across_sibling_values`;
//!   - `a_value_cap_refuses_the_value_past_it_before_building_it`, as the value cap
//!     before authentication.
//! - `an_authenticating_session.rs`:
//!   - `a_preauth_hello_beyond_a_small_cap_is_refused_before_decoding`: its value cap,
//!     and its halves after LOGON and after LOGOFF;
//!   - `a_run_queued_behind_a_logon_after_logoff_is_held_to_the_usual_cap`, both
//!     halves, each while the LOGON waits for its verdict;
//!   - `what_waits_behind_a_logon_being_verified_is_bounded`;
//!   - `a_logon_whose_session_has_ended_is_not_verified`;
//!   - `a_deferred_logon_nothing_could_verify_is_refused_as_transient`;
//!   - `a_locked_account_is_refused_before_its_credential_is_handed_over`.
//!
//!   A LOGON waits for its verdict only while the authentication pool is busy,
//!   so those cases hold the pool's one thread with a LOGON whose identity
//!   provider takes the request and does not answer.
//!
//! Not ported, and why:
//! - `truncation_is_still_reported_as_truncation` and
//!   `depth_is_restored_after_a_refusal`: the decoder's own bookkeeping. Over a
//!   socket a refused message ends its connection, and the next connection's
//!   shallow message is the control client's.
//! - The fuzz targets' invariants in `hostile.rs` (remediation plan V2 and V3):
//!   sans-io by design, so that the targets and the tests run one rule.

use std::io::Write;
use std::sync::atomic::Ordering;
use std::time::{Duration, Instant};

use engram_bolt::packstream::MAX_DEPTH;
use engram_bolt::{AUTHENTICATION_AT_CAPACITY, PREAUTH_MAX_MESSAGE_BYTES, PREAUTH_MAX_VALUES, Pack};
use engram_cypher::Value;
use engram_server::{ServerConfig, counters};

/// The started server and its clients, shared with
/// `the_hostile_session_cases_hold_over_a_real_socket`.
#[path = "support/hostile_socket.rs"]
mod socket;

/// Each test's server, stopped as its test ends.
#[path = "support/served.rs"]
mod served;

/// The identity provider whose silence holds the authentication thread.
#[path = "../../engram-oidc/tests/support/issuer.rs"]
mod issuer;

use issuer::MockIssuer;
use socket::*;

/// Nesting bombs before and after authentication, a structure where a value
/// belongs, the value cap, and the caps after LOGON and after LOGOFF. Each
/// is answered by name, and a nesting bomb's connection is then dropped at
/// the wire and the bomb named in the operator's log too (the owner's
/// decision of 2026-10-17, item 68: before, its client saw only a closed
/// connection). The control client is served after each. What is sent
/// behind a LOGON is held to its cap only while the LOGON waits for its
/// verdict, so the next test holds those cases.
#[test]
fn the_hostile_cases_are_refused_by_name_over_a_socket() {
    let _one = one_at_a_time();
    lines();
    let secrets = Secrets::new();
    let server = serve(config(&secrets, "", ""));
    let addr = server.addr;
    let slots = counters::PREAUTH_SLOTS_HELD.load(Ordering::Relaxed);
    let mut control = Control::log_on(addr);
    // Lists inside a message's structure and its map.
    let deepest = MAX_DEPTH as usize - 2;
    let too_deep = format!("nesting deeper than {MAX_DEPTH}");

    // ── Before authentication ──
    // At the limit, a HELLO is answered.
    let mut sock = connect(addr);
    sock.write_all(&hello_carrying("p", &lists(deepest))).expect("hello");
    let a = next(&mut sock);
    assert_eq!(a.tag(), Some(0x70), "a HELLO nested to the limit: {a:?}");
    drop(sock);

    // One past it, and the bombs through the other two arms that nest: each
    // answered by name, then dropped at the wire and named. A structure is
    // built, fields and all, before the check for what a client may send
    // reads its tag, so a structure bomb is refused as too deep before it
    // could be refused as a structure.
    for (case, bomb) in [
        ("a HELLO nested one past the limit", lists(deepest + 1)),
        ("a HELLO carrying a structure bomb", structures(MAX_DEPTH as usize + 8)),
        ("a HELLO carrying a map bomb", maps(MAX_DEPTH as usize + 8)),
    ] {
        let before = drops();
        let mut sock = connect(addr);
        sock.write_all(&hello_carrying("p", &bomb)).expect("hello");
        answered_too_deep(&mut sock, &too_deep, case);
        assert_eq!(next(&mut sock), Answer::Closed, "{case}: its connection was not closed after its refusal");
        refused_at_the_wire(before, &too_deep, case);
        slots_return_to(slots, case);
        control.serves(case);
    }

    // Five thousand values in five kilobytes: refused as they decode, by
    // name, and the connection ends.
    let case = "a HELLO of five thousand values";
    let before = drops();
    let many = Value::List((0..5_000).map(|i| Value::Int(i % 100)).collect::<Vec<_>>().into());
    let mut sock = connect(addr);
    sock.write_all(&msg(0x01, vec![map(&[("user_agent", s("engram-test/1")), ("padding", many.clone())])]))
        .expect("hello");
    let a = next(&mut sock);
    assert_eq!(a.tag(), Some(0x7F), "{case}: {a:?}");
    assert_eq!(a.code(), "Neo.ClientError.Request.Invalid", "{case}");
    assert!(a.text("message").contains(&format!("{PREAUTH_MAX_VALUES} values")), "{case}: {a:?}");
    assert_eq!(next(&mut sock), Answer::Closed, "{case}: nothing was established, so the connection ends");
    assert_eq!(drops(), before, "{case} was answered, so nothing was dropped at the wire");
    slots_return_to(slots, case);
    control.serves(case);

    // ── After authentication ──
    let mut alice = log_on(addr, "alice");
    // At the limit, and two hundred siblings: depth two, not two hundred.
    alice.write_all(&run_carrying("RETURN size($p) AS n", &lists(deepest))).expect("run");
    assert_eq!(the_record(&exchange(&mut alice)), [Value::Int(1)], "a parameter nested to the limit");
    let mut siblings = vec![0xD4, 200];
    for _ in 0..200 {
        siblings.extend_from_slice(&[0x91, 0x00]);
    }
    alice.write_all(&run_carrying("RETURN size($p) AS n", &siblings)).expect("run");
    assert_eq!(the_record(&exchange(&mut alice)), [Value::Int(200)], "two hundred sibling lists");

    // The usual cap: a hundred KiB and ten thousand values are answered.
    let ints = Value::List((0..10_000).map(|i| Value::Int(i % 100)).collect::<Vec<_>>().into());
    let mut b = msg(
        0x10,
        vec![
            Pack::Value(s("RETURN size($xs) AS n, size($big) AS b")),
            map(&[("xs", ints), ("big", s(&"x".repeat(100 * 1024)))]),
            map(&[]),
        ],
    );
    b.extend(pull());
    alice.write_all(&b).expect("run");
    assert_eq!(
        the_record(&exchange(&mut alice)),
        [Value::Int(10_000), Value::Int(100 * 1024)],
        "an authenticated session was held to the small cap"
    );

    // A structure where a value belongs, inside the depth limit: the
    // statement is refused by name, and the session carries on after a RESET.
    let case = "a structure as a parameter";
    let before = drops();
    alice.write_all(&run_carrying("RETURN $p", &structures(4))).expect("run");
    let r = exchange(&mut alice);
    assert_eq!(r[0].tag(), Some(0x7F), "{case}: {r:?}");
    assert_eq!(r[0].code(), "Neo.ClientError.Statement.TypeError", "{case}");
    assert!(r[0].text("message").contains("cannot be passed as a parameter"), "{case}: {r:?}");
    assert_eq!(r[1].tag(), Some(0x7E), "{case}: the PULL behind it is ignored");
    reset(&mut alice);
    assert_eq!(the_record(&run(&mut alice, "RETURN 1")), [Value::Int(1)], "{case}: the session carries on");
    assert_eq!(drops(), before, "{case} was answered, so nothing was dropped at the wire");
    control.serves(case);

    // Sixty-four KiB of nesting reaches the decoder after authentication,
    // and is answered by name, then dropped at the wire, named: never a dead
    // process.
    let case = "a 64 KiB nesting bomb as a parameter";
    let before = drops();
    alice.write_all(&run_carrying("RETURN $p", &lists(64 * 1024))).expect("run");
    answered_too_deep(&mut alice, &too_deep, case);
    assert_eq!(next(&mut alice), Answer::Closed, "{case}: its connection was not closed after its refusal");
    refused_at_the_wire(before, &too_deep, case);
    control.serves(case);

    // After LOGOFF the session is unauthenticated again, and held to the
    // small cap again.
    let case = "a LOGON of five thousand values after LOGOFF";
    let mut alice = log_on(addr, "alice");
    alice.write_all(&msg(0x6B, vec![])).expect("logoff");
    assert_eq!(next(&mut alice).tag(), Some(0x70), "LOGOFF");
    let before = drops();
    alice
        .write_all(&msg(
            0x6A,
            vec![map(&[("scheme", s("basic")), ("principal", s("alice")), ("credentials", s("pw")), ("padding", many)])],
        ))
        .expect("logon");
    let a = next(&mut alice);
    assert_eq!(a.tag(), Some(0x7F), "{case}: {a:?}");
    assert_eq!(a.code(), "Neo.ClientError.Request.Invalid", "{case}");
    assert!(a.text("message").contains(&format!("{PREAUTH_MAX_VALUES} values")), "{case}: {a:?}");
    assert_eq!(next(&mut alice), Answer::Closed, "{case}: the connection ends");
    assert_eq!(drops(), before, "{case} was answered, so nothing was dropped at the wire");
    slots_return_to(slots, case);
    control.serves(case);
}

/// A token of an organisation bound to no realm, from `idp`: asking whether
/// it verifies needs the provider's keys.
fn token(idp: &MockIssuer) -> String {
    let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).expect("clock").as_secs();
    idp.token(&serde_json::json!({
        "iss": idp.issuer(),
        "sub": "someone",
        "aud": ["engram"],
        "iat": now,
        "exp": now + 600,
        "urn:zitadel:iam:user:resourceowner:id": "org-unbound",
    }))
}

/// What waits for a LOGON's verdict (remediation plan H11, M6). The one
/// authentication thread is held by a LOGON whose identity provider takes
/// the request and does not answer, so every LOGON after it waits in the
/// queue. What a client sends behind its first LOGON meanwhile is held to
/// the cap before authentication: a hundred KiB RUN is dropped at the wire,
/// named. Behind a LOGON after LOGOFF — a driver re-authenticating a pooled
/// connection — it is held to the usual cap: the same RUN waits with the
/// LOGON, and is answered once the LOGON succeeds. A LOGON with no room left
/// to wait is refused at once, by name, and is charged to no throttle: carol
/// logs on after more such refusals than the throttle lets fail. A LOGON
/// whose connection closed while it waited is not verified and is charged
/// to nothing: with one failure enough to lock an account, alice logs on
/// after three of her wrong passwords waited on connections that closed.
/// And an account a failure has locked is refused with its right password,
/// at an unknown account's cost: the pool verifies it against the decoy, as
/// it does a name no account has, so the refusal does not tell a locked
/// account from one that does not exist (remediation plan M7). The control
/// client is served throughout, the held thread being none of the
/// engine's.
#[test]
fn a_logon_waiting_for_its_verdict_is_bounded_and_is_not_verified_once_its_connection_closes() {
    // The queue, and the places in it one address may hold: half of it.
    // Every client here connects from 127.0.0.1, so the LOGONs below wait in
    // that address's places. With five places in all it held two, and the
    // three wrong passwords below were refused at once for their address's
    // share and never waited: the test passed with the ended-session check
    // taken out, having no LOGON for it to keep (ledger L-1657).
    const QUEUE: usize = 10;
    const SHARE: usize = QUEUE / 2;
    // More LOGONs refused for want of room than the throttle lets fail
    // before it holds a principal back (three), each failure past those
    // doubling the hold: charged, the later ones would be refused as
    // throttled, and the last one's hold would outlast the release.
    const NO_ROOM: usize = 8;
    let _one = one_at_a_time();
    lines();
    let idp = MockIssuer::start();
    let secrets = Secrets::new();
    let issuer = format!(
        "[[oidc.issuer]]\nissuer = \"{}\"\naudiences = [\"engram\"]\nsystem_roots = false\n",
        idp.issuer()
    );
    // One worker, so that the sessions waiting for it are served in the order
    // they came: a control statement answered is one served after what came
    // before it. And a login deadline past anything this test waits for: the
    // held LOGON's connection is unauthenticated throughout, and the only
    // clock on the hold is to be the provider's request timeout.
    let server = serve_with(
        config(&secrets, "lockout_failures = 1\nlogin_deadline_secs = 60\n", &issuer),
        ServerConfig {
            workers: 1,
            auth_threads: 1,
            auth_queue: QUEUE,
            ..ServerConfig::default()
        },
    );
    let addr = server.addr;
    let slots = counters::PREAUTH_SLOTS_HELD.load(Ordering::Relaxed);
    let mut control = Control::log_on(addr);
    let refused = |sock: &mut engram_test_tls::Stream, code: &str, case: &str| {
        let a = next(sock);
        assert_eq!(a.tag(), Some(0x7F), "{case}: {a:?}");
        assert_eq!(a.code(), code, "{case}");
        assert_eq!(next(sock), Answer::Closed, "{case}: a refused LOGON ends its connection");
    };
    const UNAUTHORIZED: &str = "Neo.ClientError.Security.Unauthorized";

    // One failure locks wendy, and her right password is then refused, by
    // the pool, after it was verified against the decoy as a wrong one is.
    let mut sock = hello(addr);
    sock.write_all(&logon_message("wendy", "wrong")).expect("logon");
    refused(&mut sock, UNAUTHORIZED, "wendy's wrong password");
    let taken = verified();
    let mut sock = hello(addr);
    sock.write_all(&logon_message("wendy", "pw")).expect("logon");
    refused(&mut sock, UNAUTHORIZED, "wendy's right password, her account locked");
    assert_eq!(
        verified(),
        taken + 1,
        "a locked account's LOGON was refused without the verification a wrong password costs, so its refusal \
         tells a locked account apart"
    );
    control.serves("a locked account's LOGON");

    // A driver's pooled connection, logged on while the thread is free.
    let mut pooled = log_on(addr, "alice");

    // The thread, held.
    let mut holder = hello(addr);
    idp.set_blackholed(true);
    holder
        .write_all(&msg(0x6A, vec![map(&[("scheme", s("bearer")), ("credentials", s(&token(&idp)))])]))
        .expect("logon");
    let deadline = Instant::now() + SERVED_WITHIN;
    while idp.held() == 0 {
        assert!(Instant::now() < deadline, "the provider never took the held LOGON's request");
        std::thread::sleep(Duration::from_millis(5));
    }
    // The thread is held for as long as the provider's request may take: ten
    // seconds, past which it gives up on the provider and takes the next
    // LOGON. Everything up to the release below must happen inside that.
    let held = Instant::now();
    let within_the_hold = |at: &str| {
        assert!(
            held.elapsed() < Duration::from_secs(8),
            "{at}, the thread had been held {:?}, near the provider's ten-second request timeout, so it may \
             have taken a waiting LOGON before its connection closed: the host is too loaded for this case",
            held.elapsed()
        );
    };
    control.serves("the authentication thread held");

    // Behind a first LOGON waiting for its verdict, a hundred KiB RUN.
    let run_of_a_hundred_kib = || {
        let mut b = msg(
            0x10,
            vec![Pack::Value(s("RETURN size($big) AS n")), map(&[("big", s(&"x".repeat(100 * 1024)))]), map(&[])],
        );
        b.extend(pull());
        b
    };
    let case = "a hundred KiB RUN behind a first LOGON being verified";
    let before = drops();
    let mut sock = hello(addr);
    let mut b = logon_message("alice", "pw");
    b.extend(run_of_a_hundred_kib());
    send(&mut sock, &b);
    assert_eq!(next(&mut sock), Answer::Closed, "{case} was answered");
    let behind = format!("more than {PREAUTH_MAX_MESSAGE_BYTES} bytes sent behind a logon being verified before authentication");
    refused_at_the_wire(before, &behind, case);
    control.serves(case);

    // Behind a LOGON after LOGOFF, the same RUN in the same write waits with
    // the LOGON: only LOGOFF is answered before the verdict.
    let case = "a hundred KiB RUN behind a LOGON after LOGOFF being verified";
    let before = drops();
    let mut b = msg(0x6B, vec![]);
    b.extend(logon_message("alice", "pw"));
    b.extend(run_of_a_hundred_kib());
    pooled.write_all(&b).expect("re-authenticate");
    assert_eq!(next(&mut pooled).tag(), Some(0x70), "{case}: LOGOFF");
    control.serves(case);
    assert_eq!(drops(), before, "{case} was held to the cap before authentication, and dropped at the wire");

    // Three of alice's wrong passwords, waiting: with the two LOGONs before
    // them they fill the address's places, so a LOGON more from it is
    // refused at once, by name — each of carol's, however many, none charged
    // for the one before it.
    let mut waiting: Vec<_> = (0..SHARE - 2)
        .map(|_| {
            let mut sock = hello(addr);
            sock.write_all(&logon_message("alice", "wrong")).expect("logon");
            sock
        })
        .collect();
    control.serves("three LOGONs handed over");
    for i in 1..=NO_ROOM {
        let mut sock = hello(addr);
        sock.write_all(&logon_message("carol", "pw")).expect("logon");
        let case = format!(
            "carol's LOGON {i} of {NO_ROOM} with no room to wait for verification, refused as throttled \
             had the ones before it been charged"
        );
        refused(&mut sock, AUTHENTICATION_AT_CAPACITY, &case);
    }

    // Their connections close while they wait. Once the readers are gone and
    // the one worker has served the control client after them, every one of
    // their sessions has ended.
    waiting.clear();
    let closed = slots_reach(slots + 1);
    within_the_hold("once the waiting LOGONs' connections had closed");
    if let Err(n) = closed {
        panic!("the waiting LOGONs' connections closed: {n} unauthenticated slots held, {} before", slots + 1);
    }
    control.serves("the waiting LOGONs' connections closed");
    control.serves("the waiting LOGONs' connections closed");
    within_the_hold("once the control client was served after their sessions had ended");

    // The thread, freed: it verifies the pooled connection's LOGON, whose
    // RUN is then answered, and none of the LOGONs whose connections closed.
    idp.set_blackholed(false);
    let _ = next(&mut holder);
    let a = next(&mut pooled);
    assert_eq!(a.tag(), Some(0x70), "a LOGON after LOGOFF, with a hundred KiB RUN behind it: {a:?}");
    assert_eq!(
        the_record(&exchange(&mut pooled)),
        [Value::Int(100 * 1024)],
        "the RUN queued behind a LOGON after LOGOFF"
    );
    let deadline = Instant::now() + SERVED_WITHIN;
    loop {
        let mut alice = hello(addr);
        alice.write_all(&logon_message("alice", "pw")).expect("logon");
        let a = next(&mut alice);
        if a.tag() == Some(0x70) {
            assert_eq!(the_record(&run(&mut alice, "RETURN 1")), [Value::Int(1)]);
            break;
        }
        // The thread may still be taking the LOGONs nobody is left to answer.
        assert_eq!(
            a.code(),
            AUTHENTICATION_AT_CAPACITY,
            "a LOGON whose connection had closed was verified, and its failure charged to alice: {a:?}"
        );
        assert!(Instant::now() < deadline, "alice's LOGON found no room once the thread was free");
        std::thread::sleep(Duration::from_millis(20));
    }
    let mut carol = hello(addr);
    carol.write_all(&logon_message("carol", "pw")).expect("logon");
    let a = next(&mut carol);
    assert_eq!(
        a.tag(),
        Some(0x70),
        "carol's LOGON was refused once the thread was free: the {NO_ROOM} refused for want of room to wait \
         were charged to her: {a:?}"
    );
    drop(holder);
    slots_return_to(slots, "the held LOGON's connection closed");
    control.serves("the thread freed");
}

/// A message nested past the depth limit, read whole, is answered by name
/// before its connection closes (the owner's decision of 2026-10-17, item
/// 68): a FAILURE `Neo.ClientError.Request.Invalid` naming the limit, as the
/// operator's log line names it (`too_deep`). Before, its client saw only a
/// closed connection.
fn answered_too_deep(sock: &mut engram_test_tls::Stream, too_deep: &str, case: &str) {
    let a = next(sock);
    assert_eq!(a.tag(), Some(0x7F), "{case} was not answered by name before its connection closed: {a:?}");
    assert_eq!(a.code(), "Neo.ClientError.Request.Invalid", "{case}");
    assert!(a.text("message").contains(too_deep), "{case}: the FAILURE does not name the depth limit: {a:?}");
}
