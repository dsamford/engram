#![allow(clippy::disallowed_methods)]
//! A burst of late audit records, over a real socket (ledger L-2552).
//!
//! A reply that follows an audit record waits, on the release thread, for the
//! record to be durable, two seconds at most; under `fail_closed`, the
//! default, one later than that is withheld and its connection closed. A
//! client whose LOGON was closed logs on again, as a driver does, and its new
//! LOGON's record waits on the same trail, so a trail that stalls for
//! seconds closes a LOGON every two seconds for each client trying.
//!
//! Each case stalls a served trail on purpose, once in the trail's sync and
//! once between its passes, and logs a client on again and again through the
//! stall. Every LOGON is withheld and closed, counted by the server as a
//! record not durable in time, as late (not refused, not a trail gone), and
//! as a LOGON's; the line the server writes names the step the trail was in;
//! and once the trail goes on, every login is on the record and the next
//! LOGON is answered.
//!
//! The tests run one at a time: they read the process's log and stop every
//! audit trail in the process to read what theirs recorded.

use std::io::Write;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use engram_cypher::Value;

/// The started server and its clients, shared with the hostile cases.
#[path = "support/hostile_socket.rs"]
mod socket;

/// Each test's server, stopped as its test ends.
#[path = "support/served.rs"]
mod served;

use socket::*;

/// LOGONs a case makes while its trail is stalled, one after another, each
/// closed past the two-second hold before the next.
const LATE: u64 = 3;

/// The lines the server wrote since `from` of them, as one text.
fn lines_since(from: usize) -> String {
    lines().0.lock().unwrap_or_else(|e| e.into_inner())[from..].join("\n")
}

/// How many lines the server has written so far.
fn lines_now() -> usize {
    lines().0.lock().unwrap_or_else(|e| e.into_inner()).len()
}

/// Log on as alice `LATE` times while `stalled` holds the trail, each LOGON
/// withheld and its connection closed; then let the trail go and log on.
fn logons_through_a_stall(addr: std::net::SocketAddr, stalled: impl FnOnce()) {
    for i in 0..LATE {
        let mut sock = hello(addr);
        sock.write_all(&logon_message("alice", "pw")).expect("logon");
        assert_eq!(
            next(&mut sock),
            Answer::Closed,
            "LOGON {i}, whose record waited on a stalled trail past the hold, was answered; {}",
            closes_counted()
        );
    }
    stalled();
    let mut answered = log_on(addr, "alice");
    assert_eq!(the_record(&run(&mut answered, "RETURN 1")), [Value::Int(1)]);
}

/// The server's own counts of the records it gave up on: every one late and
/// a LOGON's, each withholding the one reply that followed it.
fn counted_late_logons(server: &served::Served) {
    let host = &server.host;
    assert_eq!(
        (host.audit_hold_timeouts(), host.audit_withheld()),
        (LATE, LATE),
        "the server did not count each late LOGON's record and its withheld reply; {}",
        closes_counted()
    );
    let by_cause = host.audit_hold_timeouts_by_cause();
    assert_eq!(
        by_cause,
        [("late", LATE), ("refused", 0), ("trail_gone", 0)],
        "the late records were not counted late"
    );
    let by_kind = host.audit_hold_timeouts_by_kind();
    assert!(
        by_kind.iter().all(|(kind, n)| *n == if *kind == "logon" { LATE } else { 0 }),
        "the late records were not counted as LOGONs' and nothing else: {by_kind:?}"
    );
}

/// Every login is on the record once the trail has stopped: the ones
/// withheld as late, and the last, answered.
fn every_login_on_the_record(secrets: &Secrets) {
    every_login_on_the_record_of(secrets, LATE + 1);
}

/// `logins` logins are on the record once the trail has stopped.
fn every_login_on_the_record_of(secrets: &Secrets, logins: u64) {
    stop_the_trail();
    let succeeded: u64 = records(&secrets.exported())
        .into_iter()
        .filter(|(r, _)| r["event"] == "auth_succeeded")
        .map(|(_, n)| n)
        .sum();
    assert_eq!(succeeded, logins, "a login, withheld or answered, is not on the record");
}

/// A trail whose sync stalls past the hold: each LOGON offered meanwhile is
/// withheld and closed, counted late and as a LOGON's, the line names the
/// trail's sync, and the trail's own counts show the stall it was in.
#[test]
fn a_stalled_trail_sync_withholds_each_late_logon_and_names_the_sync() {
    let _one = one_at_a_time();
    lines();
    let secrets = Secrets::new();
    let server = serve(config(&secrets, "", &secrets.audited()));
    let addr = server.addr;
    let stalled = Arc::new(AtomicBool::new(false));
    {
        let stalled = Arc::clone(&stalled);
        let trail = server.host.audit_trail().expect("the server keeps an audit trail");
        trail.delay_syncs(move |_| {
            let deadline = Instant::now() + Duration::from_secs(120);
            while stalled.load(Ordering::Acquire) && Instant::now() < deadline {
                std::thread::sleep(Duration::from_millis(2));
            }
            Duration::ZERO
        });
    }
    let slow_syncs = engram_server::audit::counters::SLOW_SYNCS.load(Ordering::Acquire);
    let from = lines_now();
    stalled.store(true, Ordering::Release);
    logons_through_a_stall(addr, || stalled.store(false, Ordering::Release));
    counted_late_logons(&server);
    let said = lines_since(from);
    assert!(
        said.contains("audit hold:")
            && said.contains("not durable within the 2000 ms hold")
            && said.contains("of kinds logon 1")
            && said.contains("in its sync step"),
        "no line named the late LOGON's record, why it was given up on, and the trail's sync it waited behind:\n{said}"
    );
    assert!(
        engram_server::audit::counters::SLOW_SYNCS.load(Ordering::Acquire) > slow_syncs,
        "the stalled sync was not counted slow"
    );
    // The holds of every LOGON after the first lie wholly inside the stall.
    assert!(
        engram_server::audit::counters::SYNC_MAX_MICROS.load(Ordering::Acquire) >= 2_000_000 * (LATE - 1),
        "the trail's longest sync is short of the stall it was in"
    );
    assert!(
        engram_server::counters::AUDIT_HOLD_WAIT_MAX_MICROS.load(Ordering::Acquire) >= 2_000_000,
        "a withheld batch's wait, its whole hold, was not shown"
    );
    every_login_on_the_record(&secrets);
}

/// A trail held between its passes, past the hold, its fsync never slow:
/// each LOGON offered meanwhile is withheld and closed, counted late and as
/// a LOGON's, and the line names the step the trail was held in, taking a
/// pass, and not its sync.
#[test]
fn a_trail_held_between_its_passes_withholds_each_late_logon_and_names_the_take() {
    let _one = one_at_a_time();
    lines();
    let secrets = Secrets::new();
    let server = serve(config(&secrets, "", &secrets.audited()));
    let addr = server.addr;
    let trail = server.host.audit_trail().expect("the server keeps an audit trail");
    let from = lines_now();
    let paused = trail.pause();
    logons_through_a_stall(addr, || drop(paused));
    counted_late_logons(&server);
    let said = lines_since(from);
    assert!(
        said.contains("audit hold:")
            && said.contains("not durable within the 2000 ms hold")
            && said.contains("of kinds logon 1")
            && said.contains("in its take step"),
        "no line named the late LOGON's record, why it was given up on, and the trail's pass it waited behind:\n{said}"
    );
    every_login_on_the_record(&secrets);
}

/// THE REMEDY (ledger L-2552): the trail's own files slow, each of their
/// three steps taking half the hold, and a LOGON offered as they begin. Its
/// record waits for the step in hand, half the hold at most, and is served
/// before the next, so its reply comes in time and its connection stays
/// open. Written one step after another with the record waiting, as before,
/// the files held it for three steps, past the hold by half as much again,
/// and its connection was closed.
#[test]
fn slow_file_steps_with_a_logon_waiting_close_no_connection() {
    /// Each slow step: half the two-second hold, so one is well inside it
    /// and three well past it.
    const STEP: Duration = Duration::from_millis(1_000);
    const LOGONS: u64 = 2;
    let _one = one_at_a_time();
    lines();
    let secrets = Secrets::new();
    let server = serve(config(&secrets, "", &secrets.audited()));
    let addr = server.addr;
    // Armed, every step of the files is slow, and the export says it has
    // begun.
    let (armed, began) = (Arc::new(AtomicBool::new(false)), Arc::new(AtomicBool::new(false)));
    {
        let (armed, began) = (Arc::clone(&armed), Arc::clone(&began));
        let trail = server.host.audit_trail().expect("the server keeps an audit trail");
        trail.delay_files(move |step| {
            if !armed.load(Ordering::Acquire) {
                return Duration::ZERO;
            }
            if step == "export" {
                began.store(true, Ordering::Release);
            }
            STEP
        });
    }
    let closes = server.host.audit_withheld();
    for i in 0..LOGONS {
        let mut sock = hello(addr);
        began.store(false, Ordering::Release);
        armed.store(true, Ordering::Release);
        let deadline = Instant::now() + Duration::from_secs(30);
        while !began.load(Ordering::Acquire) {
            assert!(Instant::now() < deadline, "the trail's files never began their export");
            std::thread::sleep(Duration::from_millis(2));
        }
        sock.write_all(&logon_message("alice", "pw")).expect("logon");
        let answer = next(&mut sock);
        armed.store(false, Ordering::Release);
        assert_eq!(
            answer.tag(),
            Some(0x70),
            "LOGON {i}, offered as the trail's slow files began, was not answered in time: {answer:?}; {}",
            closes_counted()
        );
    }
    assert_eq!(server.host.audit_withheld(), closes, "a reply was withheld while the files were slow");
    every_login_on_the_record_of(&secrets, LOGONS);
}
