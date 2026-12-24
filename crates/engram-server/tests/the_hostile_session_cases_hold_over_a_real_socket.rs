#![allow(clippy::disallowed_methods)]
//! The hostile cases of the authenticating session (security milestone §10,
//! step 7) over a real socket against a started server (remediation plan
//! V13): a mebibyte LOGON credential, a ten-thousand-key HELLO and a
//! LOGON/LOGOFF storm. `engram-bolt` holds them sans-io; this file holds the
//! server's wiring of them: its reader, its workers, the pool that verifies a
//! LOGON, the audit trail whose durable records the answers to a LOGON wait
//! for, its writer, and the slots and places a connection holds. Each
//! hostile case is refused by name, and a control client that logged on
//! before it keeps being served. `hostile_cases_over_a_socket` holds the
//! rest of the hostile cases the same way.
//!
//! A refusal has its name where the server gives one. A message read whole
//! is answered with a FAILURE whose code and message name what was refused.
//! A message the wire refuses while it is still arriving has no answer: the
//! server drops the connection, counts the drop as a wire refusal and not a
//! panic, and names the refusal in its log line to the operator.
//!
//! Ported here, by the name each has in `engram-bolt`'s
//! `an_authenticating_session.rs`:
//! - `a_one_mebibyte_logon_credential_is_refused_before_any_authenticator_reads_it`;
//! - `a_two_thousand_key_hello_is_answered_and_nothing_of_it_is_echoed`, beside the
//!   ten-thousand-key HELLO the milestone names;
//! - `a_logon_logoff_storm_leaves_nothing_of_any_principal_behind`.
//!
//! The tests run one at a time: they read process-wide counters and the
//! process's log, and stop every audit trail in the process to read what
//! theirs recorded.

use std::collections::BTreeMap;
use std::io::Write;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use engram_bolt::{MAX_CREDENTIAL_BYTES, PREAUTH_MAX_MESSAGE_BYTES, PREAUTH_MAX_VALUES, Pack};
use engram_cypher::Value;
use engram_key::{Namespace, Realm};
use engram_server::audit::counters::RECORDS;
use engram_server::counters;
use engram_store::Store;

/// The started server and its clients, shared with `hostile_cases_over_a_socket`.
#[path = "support/hostile_socket.rs"]
mod socket;

/// Each test's server, stopped as its test ends.
#[path = "support/served.rs"]
mod served;

use socket::*;

/// A mebibyte is past the cap on a message before authentication (M6), so
/// the wire refuses it while it is still arriving and nothing decodes it: no
/// authenticator reads it, and the connection is dropped with the cap named
/// in the operator's log. A credential past its own size limit inside a
/// message the wire takes is refused unread, by name, with one message for
/// every cause, and recorded. A credential of ordinary size still reaches
/// the pool that verifies it, so the count that did not move would have.
/// Nothing of any of the four credentials reaches the audit trail's export
/// or the operator's log.
#[test]
fn a_one_mebibyte_logon_credential_over_a_socket_is_refused_and_the_server_keeps_serving() {
    let _one = one_at_a_time();
    lines();
    let secrets = Secrets::new();
    let server = serve(config(&secrets, "", &secrets.audited()));
    let addr = server.addr;
    let slots = counters::PREAUTH_SLOTS_HELD.load(Ordering::Relaxed);
    let mut control = Control::log_on(addr);
    let taken = verified();

    let huge = "a".repeat(1 << 20);
    let cap = format!("larger than {PREAUTH_MAX_MESSAGE_BYTES} bytes before authentication");
    for (scheme, principal, credentials) in [("bearer", "", huge.as_str()), ("basic", huge.as_str(), "pw")] {
        let case = format!("a mebibyte {scheme} LOGON");
        let before = drops();
        let mut sock = hello(addr);
        send(
            &mut sock,
            &msg(0x6A, vec![map(&[("scheme", s(scheme)), ("principal", s(principal)), ("credentials", s(credentials))])]),
        );
        let a = next(&mut sock);
        assert_eq!(a, Answer::Closed, "{case} was answered");
        refused_at_the_wire(before, &cap, &case);
        slots_return_to(slots, &case);
        control.serves(&case);
    }

    let long = "a".repeat(2 * MAX_CREDENTIAL_BYTES);
    for (scheme, principal, credentials) in [("bearer", "", long.as_str()), ("basic", long.as_str(), "pw")] {
        let case = format!("a {scheme} LOGON twice the credential limit");
        let before = drops();
        let mut sock = hello(addr);
        sock.write_all(&msg(
            0x6A,
            vec![map(&[("scheme", s(scheme)), ("principal", s(principal)), ("credentials", s(credentials))])],
        ))
        .expect("logon");
        let a = next(&mut sock);
        assert_eq!(a.tag(), Some(0x7F), "{case}: {a:?}");
        assert_eq!(a.code(), "Neo.ClientError.Security.Unauthorized", "{case}");
        assert_eq!(a.text("message"), "authentication failed", "{case}: one message for every cause");
        assert_eq!(next(&mut sock), Answer::Closed, "{case}: a refused LOGON ends its connection");
        assert_eq!(drops(), before, "{case} was answered, so nothing was dropped at the wire");
        slots_return_to(slots, &case);
        control.serves(&case);
    }
    assert_eq!(verified(), taken, "an oversized credential reached the pool that verifies credentials");

    // An ordinary credential still reaches it.
    let mut alice = log_on(addr, "alice");
    assert_eq!(verified(), taken + 1, "an ordinary LOGON was not verified by the pool");
    assert_eq!(the_record(&run(&mut alice, "RETURN 1")), [Value::Int(1)]);
    control.serves("the ordinary LOGON");

    // Each credential past its limit is on the record as an authentication
    // failure that names the limit: the first of its interval a record of
    // its own, and the repetition counted into the interval's record, which
    // the trail writes as it stops.
    stop_the_trail();
    let exported = secrets.exported();
    let oversized: Vec<_> = records(&exported)
        .into_iter()
        .filter(|(r, _)| r["event"] == "auth_failed" && r["scheme"] == "oversized")
        .collect();
    assert!(
        oversized.iter().all(|(r, _)| r["reason"] == "the credential exceeds the size limit"),
        "an oversized credential's refusal does not name the size limit:\n{exported}"
    );
    assert_eq!(
        oversized.iter().map(|(_, n)| n).sum::<u64>(),
        2,
        "the two credentials past their limit are not each on the record:\n{exported}"
    );
    let credential = [b'a'; 64];
    assert!(
        !exported.as_bytes().windows(credential.len()).any(|w| w == credential),
        "a credential's bytes reached the audit trail's export"
    );
    let said = lines().0.lock().unwrap_or_else(|e| e.into_inner()).join("\n");
    assert!(
        !said.as_bytes().windows(credential.len()).any(|w| w == credential),
        "a credential's bytes reached the operator's log"
    );
}

/// Two thousand extras — about as many as a message before authentication
/// may carry (M6) — are answered, and HELLO's reply does not grow with them.
/// Ten thousand are past the value cap: keys of three characters and values
/// of one byte keep them inside the byte cap, so the message is read whole
/// and refused by name, and nothing of it is echoed. (Ten thousand longer
/// keys are past the byte cap too, which the mebibyte LOGON holds.)
#[test]
fn a_ten_thousand_key_hello_over_a_socket_is_refused_and_the_server_keeps_serving() {
    let _one = one_at_a_time();
    lines();
    let secrets = Secrets::new();
    let server = serve(config(&secrets, "", ""));
    let addr = server.addr;
    let slots = counters::PREAUTH_SLOTS_HELD.load(Ordering::Relaxed);
    let mut control = Control::log_on(addr);
    let before = drops();

    let mut sock = connect(addr);
    let extras: BTreeMap<String, Value> = (0..2_000).map(|i| (format!("k{i}"), Value::Int(i))).collect();
    sock.write_all(&msg(0x01, vec![Pack::Value(Value::Map(extras))])).expect("hello");
    let a = next(&mut sock);
    assert_eq!(a.tag(), Some(0x70), "a HELLO of two thousand extras: {a:?}");
    let keys = a.meta();
    assert!(keys.len() < 8, "HELLO's reply grew with its input: {} keys", keys.len());
    assert!(keys.keys().all(|k| !k.starts_with('k')), "an extra was echoed: {keys:?}");
    sock.write_all(&logon_message("alice", "pw")).expect("logon");
    assert_eq!(next(&mut sock).tag(), Some(0x70), "the session two thousand extras were sent on logs on");
    control.serves("a HELLO of two thousand extras");

    const MARKER: &str = "an-extra-nobody-may-echo";
    let digits: Vec<char> = ('a'..='z').chain('A'..='Z').chain('0'..='9').collect();
    let mut extras: BTreeMap<String, Value> = (0..10_000)
        .map(|i| {
            let k: String = [i / (62 * 62), i / 62 % 62, i % 62].iter().map(|&d| digits[d]).collect();
            (k, Value::Int(0))
        })
        .collect();
    extras.insert(MARKER.into(), s(MARKER));
    assert_eq!(extras.len(), 10_001);
    let hello = msg(0x01, vec![Pack::Value(Value::Map(extras))]);
    assert!(
        hello.len() < PREAUTH_MAX_MESSAGE_BYTES && 2 * 10_000 > PREAUTH_MAX_VALUES,
        "the HELLO is {} bytes: it must fit the byte cap, so that the value cap refuses it",
        hello.len()
    );
    let mut sock = connect(addr);
    sock.write_all(&hello).expect("hello");
    let a = next(&mut sock);
    assert_eq!(a.tag(), Some(0x7F), "a HELLO of ten thousand extras was answered: {a:?}");
    assert_eq!(a.code(), "Neo.ClientError.Request.Invalid");
    let message = a.text("message");
    assert!(message.contains(&format!("{PREAUTH_MAX_VALUES} values")), "the refusal does not name its cap: {message}");
    let meta = a.meta();
    assert_eq!(meta.keys().map(String::as_str).collect::<Vec<_>>(), ["code", "message"], "{meta:?}");
    let said: Vec<u8> = match &a {
        Answer::Message(_, fields) => fields.iter().flat_map(encoded).collect(),
        Answer::Closed => Vec::new(),
    };
    assert!(
        !said.windows(MARKER.len()).any(|w| w == MARKER.as_bytes()),
        "the refusal echoed an extra it was sent"
    );
    assert_eq!(next(&mut sock), Answer::Closed, "nothing was established, so the connection ends");
    assert_eq!(drops(), before, "the HELLO was read whole and answered, so nothing was dropped at the wire");
    slots_return_to(slots, "a HELLO of ten thousand extras");
    control.serves("a HELLO of ten thousand extras");
}

/// Thousands of LOGON and LOGOFF cycles on one connection, each leaving a
/// result unpulled for the next principal to try to take, leave nothing of
/// any principal behind. Each principal may hold one connection and one
/// MiB of unpulled results, and the cycles' results add up to more than
/// twice that: a LOGOFF that kept a principal's place or its result would
/// have a later cycle refused. A result from before the last LOGOFF cannot
/// be pulled after the next LOGON, and when the connection closes every
/// slot and place it held is given back. Any refusal on the way is the rate
/// limit's, by name. Every login is on the record, and none is answered
/// before its record is durable. Meanwhile a control client is served
/// throughout, its slowest statement but one in a hundred under a bound
/// past what a server with no storm beside it takes at the same moment.
///
/// That server, of realm 2 and in this process, is asked what the control
/// client asks, in step with it, by a control client of its own: a host
/// loaded by more than this test — a build, another suite — slows both,
/// while a storm that held the control client back holds back only its own
/// server's. The bound was two seconds of wall clock alone, which a host
/// loaded enough breaks with no fault of the server's (ledger L-1729, as
/// G4's bounds were, L-1660).
///
/// Once, mid-storm, the trail's fsync stalls past the server's hold on the
/// reply, as a host's disk stalls behind other writes: the LOGON's SUCCESS
/// is withheld and its connection closed, which is what `fail_closed`
/// answers a record not durable in time with. That close is the server's
/// to make and the storm goes on, on a new connection, once the trail has
/// caught up and the closed one has given its places back. Beside a full
/// suite the storm once met such a
/// close by chance, at its 494th cycle, and stopped there (ledger L-1608);
/// here it meets one on purpose, and any other close still stops it.
#[test]
fn a_logon_logoff_storm_over_a_socket_leaves_nothing_behind_and_the_server_keeps_serving() {
    const CYCLES: usize = 2_000;
    // Past the reference server's own 99th percentile.
    const P99_UNDER: Duration = Duration::from_secs(2);
    // The cycle whose LOGON's record meets a stalled fsync, and how long the
    // stall: twice the server's hold on the reply.
    const STALLED_AT: usize = 200;
    const STALL: Duration = Duration::from_secs(4);
    let _one = one_at_a_time();
    lines();
    let query = format!("RETURN '{}' AS s", "x".repeat(2_500));
    let held = {
        use engram_graph::{Graph, run_stmt};
        let g = Graph::new(Store::new(), Realm(1), Namespace(1));
        let r = run_stmt(&g, &engram_cypher::parse_any(&query).expect("parse"), BTreeMap::new()).expect("run");
        engram_bolt::result_bytes(&r)
    };
    assert!(
        held * CYCLES / 2 > 2 << 20,
        "each principal's unpulled results add up to {} bytes: a kept one must overrun its MiB",
        held * CYCLES / 2
    );
    let secrets = Secrets::new();
    let server = serve(config(
        &secrets,
        "",
        &format!("[limits]\nconnections_per_principal = 1\nunpulled_results_mb = 1\n{}", secrets.audited()),
    ));
    let (host, addr) = (&server.host, server.addr);
    // The reference: served as this server is — TLS, the same accounts, an
    // audit trail its LOGONs wait for, the same limits — with no storm.
    let beside = Secrets::new();
    let reference = serve_in(
        Realm(2),
        config_in(
            Realm(2),
            &beside,
            "",
            &format!("[limits]\nconnections_per_principal = 1\nunpulled_results_mb = 1\n{}", beside.audited()),
        ),
    );
    // One of the trail's fsyncs, asked for mid-storm, stalls past the hold.
    let trail = host.audit_trail().expect("the server keeps an audit trail");
    let stall = Arc::new(AtomicBool::new(false));
    {
        let stall = Arc::clone(&stall);
        trail.delay_syncs(move |_| if stall.swap(false, Ordering::AcqRel) { STALL } else { Duration::ZERO });
    }
    let slots = counters::PREAUTH_SLOTS_HELD.load(Ordering::Relaxed);
    let before = drops();
    // The LOGONs this server answered with SUCCESS: each is to be on the
    // record.
    let mut logons = 0;

    // The control client, at a pace well inside its own statement rate, and
    // the reference's, asked the same right after it.
    let mut control = Control::log_on(addr);
    logons += 1;
    let mut asked_beside = Control::log_on(reference.addr);
    let storming = Arc::new(AtomicBool::new(true));
    let watch = {
        let storming = Arc::clone(&storming);
        std::thread::spawn(move || {
            let (mut took, mut took_beside) = (Vec::new(), Vec::new());
            while storming.load(Ordering::Relaxed) {
                took.push(control.serves("the storm's cycles so far"));
                took_beside.push(asked_beside.serves("the storm's cycles so far, on a server with no storm"));
                std::thread::sleep(Duration::from_millis(5));
            }
            (control, took, took_beside)
        })
    };

    let mut storm = hello(addr);
    let mut limited = 0;
    // LOGONs whose SUCCESS the server withheld, their records late: each is
    // on the record, as one answered is.
    let mut withheld = 0u64;
    // Each principal's statements that ran and left their results unpulled.
    let mut ran = [0usize; 2];
    // Records durable before the storm: each of its LOGONs' is made durable
    // after this, and before the LOGON is answered.
    let durable = RECORDS.load(Ordering::Acquire);
    for i in 0..CYCLES {
        let who = if i % 2 == 0 { "alice" } else { "wendy" };
        if i == STALLED_AT {
            stall.store(true, Ordering::Release);
        }
        let mut b = logon_message(who, "pw");
        b.extend(msg(0x10, vec![Pack::Value(s(&query)), map(&[]), map(&[])]));
        b.extend(msg(0x6B, vec![]));
        // This server's own count: another's withheld reply is not this
        // close's cause (ledger L-1732).
        let withheld_before = host.audit_withheld();
        storm.write_all(&b).expect("a cycle");
        let mut a = next(&mut storm);
        if a == Answer::Closed && host.audit_withheld() > withheld_before {
            // Withheld, its record late: the cycle again on a new connection.
            withheld += 1;
            (storm, a) = logged_on_again(addr, trail, who);
            let mut b = msg(0x10, vec![Pack::Value(s(&query)), map(&[]), map(&[])]);
            b.extend(msg(0x6B, vec![]));
            storm.write_all(&b).expect("the cycle again");
        }
        // Read the instant the reply arrives: the count moves only once a
        // record's batch is synced.
        let since = RECORDS.load(Ordering::Acquire) - durable;
        assert_eq!(a.tag(), Some(0x70), "cycle {i}: {who}'s LOGON: {a:?}; {}", closes_counted());
        logons += 1;
        assert!(
            since > i as u64,
            "cycle {i}: {who}'s LOGON was answered before its audit record was durable: {since} records \
             durable since the storm began, and {} of its LOGONs answered",
            i + 1
        );
        let answered = next(&mut storm);
        match answered.tag() {
            Some(0x70) => ran[i % 2] += 1,
            Some(0x7F) => {
                assert_eq!(
                    answered.code(),
                    "Neo.TransientError.General.RateLimitExceeded",
                    "cycle {i}: {who}'s statement was refused, and not at its rate: {answered:?}"
                );
                limited += 1;
                assert_eq!(next(&mut storm).tag(), Some(0x7E), "cycle {i}: LOGOFF behind a failure");
                reset(&mut storm);
                storm.write_all(&msg(0x6B, vec![])).expect("logoff");
            }
            _ => panic!("cycle {i}: {who}'s statement: {answered:?}"),
        }
        let off = next(&mut storm);
        assert_eq!(off.tag(), Some(0x70), "cycle {i}: {who}'s LOGOFF: {off:?}");
    }
    storming.store(false, Ordering::Relaxed);
    let (mut control, mut took, mut took_beside) = watch.join().expect("the control client");
    assert!(withheld >= 1, "the LOGON whose record met the stalled fsync was not withheld: {}", closes_counted());
    // A statement refused at its rate left nothing unpulled: those that ran
    // must still overrun each principal's MiB, or a LOGOFF that kept its
    // result would go unseen.
    for (who, n) in [("alice", ran[0]), ("wendy", ran[1])] {
        assert!(
            n * held > 2 << 20,
            "{who} ran {n} of its {} statements, {limited} of the storm's being refused at the statement \
             rate: its unpulled results add up to {} bytes, which do not overrun its MiB",
            CYCLES / 2,
            n * held
        );
    }

    // The last result left unpulled is not the next principal's to take.
    storm.write_all(&logon_message("alice", "pw")).expect("logon");
    assert_eq!(next(&mut storm).tag(), Some(0x70), "alice logs on after the storm");
    logons += 1;
    storm.write_all(&pull()).expect("pull");
    let a = next(&mut storm);
    assert_eq!(a.tag(), Some(0x7F), "a result from before the last LOGOFF was pulled: {a:?}");
    reset(&mut storm);
    assert_eq!(the_record(&run(&mut storm, "RETURN 1")), [Value::Int(1)], "the storm's session is usable");

    // Closed, the connection gives back every place it held: each principal
    // logs on again on a new one, with its place of one.
    drop(storm);
    for who in ["alice", "wendy"] {
        let deadline = Instant::now() + SERVED_WITHIN;
        loop {
            let mut sock = hello(addr);
            sock.write_all(&logon_message(who, "pw")).expect("logon");
            let a = next(&mut sock);
            if a.tag() == Some(0x70) {
                logons += 1;
                break;
            }
            assert_eq!(a.code(), engram_bolt::CONNECTIONS_AT_CAPACITY, "{who}: {a:?}");
            assert!(Instant::now() < deadline, "the storm's closed connection kept {who}'s place: {a:?}");
            std::thread::sleep(Duration::from_millis(20));
        }
    }
    slots_return_to(slots, "the storm");
    assert_eq!(drops(), before, "the storm dropped a connection");

    took.sort();
    took_beside.sort();
    assert!(took.len() >= 10, "the control client ran {} statements through the storm", took.len());
    let p99 = took[took.len() * 99 / 100];
    let p99_beside = took_beside[took_beside.len() * 99 / 100];
    eprintln!(
        "the control client's p99 through {CYCLES} cycles {p99:?}, max {:?}; a server with no storm, asked the same in \
         step, p99 {p99_beside:?}, max {:?}",
        took[took.len() - 1],
        took_beside[took_beside.len() - 1]
    );
    assert!(
        p99 < P99_UNDER + p99_beside,
        "the control client's p99 through {CYCLES} cycles was {p99:?} ({} statements, {limited} cycles rate-limited), \
         over the {P99_UNDER:?} bound past the {p99_beside:?} a server with no storm took at its 99th percentile, asked \
         the same in step",
        took.len()
    );
    control.serves("the storm");

    // Every login is on the record: once the trail has stopped, everything
    // it took is exported.
    stop_the_trail();
    let exported = secrets.exported();
    let succeeded: u64 = records(&exported)
        .into_iter()
        .filter(|(r, _)| r["event"] == "auth_succeeded")
        .map(|(_, n)| n)
        .sum();
    assert_eq!(
        succeeded,
        logons + withheld,
        "every login is on the record: {logons} LOGONs answered with SUCCESS, and {withheld} withheld once their \
         records were late"
    );
}

/// Two servers in one process, the first's audit trail stalled past its
/// hold for a LOGON: the first withholds that LOGON's SUCCESS and closes its
/// connection, and counts the withheld reply and its hold's timeout as its
/// own; the second, which withheld nothing, counts neither. The process's
/// counts add up every server it runs, and a test that judged a close by
/// them retried a close another test's server had made, or took one of its
/// own for another's (ledger L-1732).
#[test]
fn a_servers_withheld_replies_are_counted_as_its_own() {
    let _one = one_at_a_time();
    lines();
    let (first, second) = (Secrets::new(), Secrets::new());
    let stalled = serve(config(&first, "", &first.audited()));
    let quiet = serve(config(&second, "", &second.audited()));
    let (stalled_addr, quiet_addr) = (stalled.addr, quiet.addr);
    let stall = Arc::new(AtomicBool::new(false));
    {
        let stall = Arc::clone(&stall);
        let trail = stalled.host.audit_trail().expect("the server keeps an audit trail");
        trail.delay_syncs(move |_| if stall.swap(false, Ordering::AcqRel) { Duration::from_secs(4) } else { Duration::ZERO });
    }
    let process = counters::AUDIT_WITHHELD.load(Ordering::Acquire);
    let mut held = hello(stalled_addr);
    stall.store(true, Ordering::Release);
    held.write_all(&logon_message("alice", "pw")).expect("logon");
    assert_eq!(next(&mut held), Answer::Closed, "the LOGON whose record met the stalled fsync was answered; {}", closes_counted());
    // Meanwhile the other server logs a client on, and holds its reply for
    // its own record, which its own trail makes durable.
    let mut served = log_on(quiet_addr, "alice");
    assert_eq!(the_record(&run(&mut served, "RETURN 1")), [Value::Int(1)]);
    assert!(counters::AUDIT_WITHHELD.load(Ordering::Acquire) > process, "the process counted the withheld reply");
    assert_eq!(
        (stalled.host.audit_withheld(), stalled.host.audit_hold_timeouts()),
        (1, 1),
        "the stalled server did not count its withheld LOGON as its own; {}",
        closes_counted()
    );
    assert_eq!(
        (quiet.host.audit_withheld(), quiet.host.audit_hold_timeouts()),
        (0, 0),
        "the server that withheld nothing counted another server's withheld reply as its own; {}",
        closes_counted()
    );
}

/// `who` logged on on a new connection, and its LOGON's answer, once `trail`
/// has made durable every record it held when a withheld LOGON's connection
/// closed, and that connection has given back its place: until then the
/// server refuses the LOGON at the principal's one connection, and the
/// refusal ends the new connection.
///
/// The LOGON was withheld because the trail's pass was slow, and a retry
/// offered while that pass lasts waits out the rest of it: with a stall of
/// twice the hold, its own record, or a refusal's, waited about the hold
/// again, at the edge of being withheld too, and with the stall made 5 s it
/// was (ledger L-1608). So it is offered once the trail has caught up, as a
/// record of the test's own, durable after everything before it, says.
fn logged_on_again(
    addr: std::net::SocketAddr,
    trail: &engram_server::audit::AuditHandle,
    who: &str,
) -> (engram_test_tls::Stream, Answer) {
    trail
        .durable(
            Realm(1),
            None,
            None,
            engram_audit::AuditEvent::privileged("the storm waits for the trail before it logs on again"),
            Duration::from_secs(60),
        )
        .unwrap_or_else(|_| panic!("the trail never made what it held durable; {}", closes_counted()));
    let deadline = Instant::now() + SERVED_WITHIN;
    loop {
        let mut sock = hello(addr);
        sock.write_all(&logon_message(who, "pw")).expect("logon");
        let a = next(&mut sock);
        if a.tag() == Some(0x70) {
            return (sock, a);
        }
        assert_ne!(a, Answer::Closed, "{who} logging on again: {a:?}; {}", closes_counted());
        assert_eq!(a.code(), engram_bolt::CONNECTIONS_AT_CAPACITY, "{who} logging on again: {a:?}");
        assert!(Instant::now() < deadline, "the closed connection kept {who}'s place: {a:?}");
        std::thread::sleep(Duration::from_millis(20));
    }
}
