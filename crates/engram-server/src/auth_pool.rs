//! The authentication pool (remediation plan H11): the threads that verify
//! LOGON credentials, so the engine workers never do.
//!
//! Verifying a credential can be slow for reasons no session controls: a
//! password is stretched with argon2 — 19 MiB and two passes — and a bearer
//! token may need its identity provider's keys, one network round trip with
//! a ten-second timeout. On an engine worker either one held every session
//! pinned to that worker for as long as it took, so one unauthenticated
//! peer, or one unreachable provider, stalled tenants that had nothing to do
//! with it. Here a worker hands the credential over and goes on serving; the
//! verdict comes back as a message in the session's own queue, and the
//! session resumes where it waited, on whichever worker takes its next turn.
//!
//! **Bounded, and it refuses rather than parks.** A fixed number of threads
//! — two by default — take LOGONs from a queue of fixed length; a LOGON that
//! finds the queue full is refused at once with a transient error, never
//! made to wait for room. The memory key stretching takes is bounded by the
//! thread count, where before it grew with the number of workers.
//!
//! **Shared out by source.** One source's LOGONs hold at most its share of
//! the queue's places — as many as the unauthenticated connections one
//! address may hold, and never more than half the queue, so a share raised
//! for an address many clients sit behind, or a queue shortened below it,
//! still leaves every other source room. One past the share is refused as
//! transient, as one that finds the queue full is, but answered and recorded
//! as its source's share ([`PendingLogon::at_source_share`]): the threads may
//! be idle and the queue nearly empty. A LOGON keeps its place until a thread
//! takes it, whether or not anyone is left to answer it, so without the
//! share one source that connected, sent a LOGON and closed, over and over
//! while the threads were busy, filled the queue, and every other source's
//! LOGON was refused until the threads caught up. Here an IPv6 address is
//! counted by its /64 ([`engram_authz::source_prefix`]), so one host cannot
//! be 2^64 sources, as the login throttle and the cap on unauthenticated
//! connections count it; a client a gateway relays is a source of its own
//! under its label; and a program's own in-process connections
//! ([`engram_authz::is_uncounted_source`]) are held to the queue's length
//! alone, as they are to no connection cap.
//!
//! The throttle is decided on the worker before the hand-over, because it is
//! cheap: a LOGON it refuses never takes a place in the queue. A locked local
//! account is not refused there: it is verified here against the decoy, as
//! an unknown one is, so the time a refusal takes does not tell the two
//! apart (remediation plan M7). A LOGON whose connection has closed by the
//! time a thread takes it is not verified at all, and nor is one taken once the
//! database has been told to stop: nobody is left to answer either.

use std::collections::BTreeMap;
use std::sync::mpsc::{Receiver, SyncSender, TrySendError, sync_channel};
use std::sync::{Arc, Mutex};

use engram_bolt::{LogonVerdict, PendingLogon};

use crate::control::Control;

/// Where a verdict goes: to the session's queue, for its next turn.
type Deliver = Box<dyn FnOnce(LogonVerdict) + Send>;

/// A LOGON, where its verdict goes, and its place in its source's share.
type Job = (PendingLogon, Deliver, Place);

/// A handle on the pool; cloned into every worker. The threads stop once
/// every handle is gone.
#[derive(Clone)]
pub(crate) struct AuthPool {
    jobs: SyncSender<Job>,
    waiting: Arc<Waiting>,
}

/// The LOGONs each source has waiting in the queue, and the most one source
/// may have.
struct Waiting {
    share: usize,
    by_source: Mutex<BTreeMap<String, usize>>,
}

impl Waiting {
    /// A place for one more LOGON from `source`: `None` — its source's
    /// LOGONs hold its share already.
    fn take(self: &Arc<Self>, source: &str) -> Option<Place> {
        if engram_authz::is_uncounted_source(source) {
            return Some(Place {
                waiting: None,
                source: String::new(),
            });
        }
        let source = engram_bolt::source_prefix(source).into_owned();
        let mut by_source = self.by_source.lock().unwrap_or_else(|e| e.into_inner());
        let n = by_source.get(&source).copied().unwrap_or(0);
        if n >= self.share {
            return None;
        }
        by_source.insert(source.clone(), n + 1);
        Some(Place {
            waiting: Some(Arc::clone(self)),
            source,
        })
    }
}

/// One LOGON's place in its source's share of the queue: given back when a
/// thread takes the LOGON, or when it is dropped untaken — refused at the
/// full queue, or left in it as the pool ends.
struct Place {
    waiting: Option<Arc<Waiting>>,
    source: String,
}

impl Drop for Place {
    fn drop(&mut self) {
        let Some(waiting) = self.waiting.take() else {
            return;
        };
        let mut by_source = waiting.by_source.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(n) = by_source.get_mut(&self.source) {
            *n -= 1;
            if *n == 0 {
                by_source.remove(&self.source);
            }
        }
    }
}

impl AuthPool {
    /// `threads` verifying threads (at least one) behind a queue of `queue`
    /// LOGONs, of which one source's may hold `per_source`, but never more
    /// than half of them (and at least one), started through `ctl`, so a
    /// close joins them: they end once the last handle is gone, which is
    /// with the last engine worker. A thread that could not be started is
    /// the boot's to refuse ([`Control::spawn_failure`]).
    pub(crate) fn start(ctl: &Arc<Control>, threads: usize, queue: usize, per_source: usize) -> AuthPool {
        let (jobs, rx) = sync_channel::<Job>(queue);
        let rx = Arc::new(Mutex::new(rx));
        for n in 0..threads.max(1) {
            let (rx, ctl_n) = (Arc::clone(&rx), Arc::clone(ctl));
            ctl.must_spawn(format!("auth-{n}"), None, move || serve(&rx, &ctl_n));
        }
        AuthPool {
            jobs,
            waiting: Arc::new(Waiting {
                share: share_of_the_queue(queue, per_source),
                by_source: Mutex::new(BTreeMap::new()),
            }),
        }
    }

    /// Queue `pending`; `deliver` is handed its verdict on a pool thread.
    /// `Err` is the verdict to answer it with instead, since nothing will
    /// verify it: its source's LOGONs hold its share of the queue, or the
    /// queue is full.
    pub(crate) fn submit(&self, pending: PendingLogon, deliver: Deliver) -> Result<(), Box<LogonVerdict>> {
        let Some(place) = self.waiting.take(pending.source()) else {
            crate::counters::LOGONS_REFUSED_AT_THEIR_SOURCES_SHARE.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            return Err(Box::new(pending.at_source_share()));
        };
        match self.jobs.try_send((pending, deliver, place)) {
            Ok(()) => Ok(()),
            Err(TrySendError::Full((pending, _, _)) | TrySendError::Disconnected((pending, _, _))) => {
                Err(Box::new(pending.unattempted()))
            }
        }
    }
}

/// The most of a queue of `queue` places one source's LOGONs may hold:
/// `per_source`, the unauthenticated connections one address may hold, but
/// never more than half the queue, and at least one. Tied to the connections
/// alone, a share raised for an address many clients sit behind — or a
/// queue shortened below it — was the whole queue again, for that one
/// address to fill.
fn share_of_the_queue(queue: usize, per_source: usize) -> usize {
    per_source.min(queue / 2).max(1)
}

fn serve(rx: &Mutex<Receiver<Job>>, ctl: &Control) {
    loop {
        // The lock is held only to take a job, so the threads take turns at
        // the queue and verify side by side.
        let job = rx.lock().unwrap_or_else(|e| e.into_inner()).recv();
        let Ok((pending, deliver, place)) = job else {
            return;
        };
        // Taken: no longer waiting, so its source may queue another.
        drop(place);
        crate::counters::LOGONS_TAKEN_BY_THE_AUTHENTICATION_POOL.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        // The database is closing: the LOGON is answered as one nothing
        // verified, and nothing is charged for it. Its session cannot be
        // told it once the workers have stopped taking messages, and so is
        // not dropped either and never reads as ended; verifying a backlog
        // of them — a password's key stretching each, or a provider's round
        // trip — would hold these threads past the close's wait for them.
        if ctl.stopping() {
            let verdict = pending.unattempted();
            drop(pending);
            deliver(verdict);
            continue;
        }
        // A panic in an authenticator ends that verification, not the
        // thread, and the LOGON is still answered — refused as a
        // verification that ended without an answer, rather than left
        // waiting until its deadline.
        let verdict = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| pending.authenticate()))
            .unwrap_or_else(|_| pending.crashed());
        drop(pending);
        deliver(verdict);
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use std::sync::Mutex;
    use std::time::Duration;

    use engram_authz::{AuthError, Authenticator, Credentials, LoginThrottle, PolicySnapshot, Principal, ThrottleConfig};
    use engram_bolt::{AuditRefused, AuditSink, AuditTicket, BoltServer, BookmarkKey, Pack, SessionSecurity};
    use engram_cypher::Value;
    use engram_key::{Namespace, Realm};

    use super::*;

    /// An authenticator that panics on every credential.
    pub(crate) struct Panics;

    impl Authenticator for Panics {
        fn accepts(&self, _: &Credentials<'_>) -> bool {
            true
        }
        fn authenticate(&self, _: &Credentials<'_>, _: u64) -> Result<Principal, AuthError> {
            panic!("an authenticator that panics");
        }
    }

    /// The reasons of the failed logins recorded.
    #[derive(Default)]
    struct Failures(Mutex<Vec<String>>);

    impl AuditSink for Failures {
        fn record(
            &self,
            _: u64,
            _: Realm,
            _: Option<&Principal>,
            event: engram_audit::AuditEvent,
        ) -> Result<Option<AuditTicket>, AuditRefused> {
            if let engram_audit::AuditEvent::AuthFailed { reason, .. } = event {
                self.0.lock().unwrap_or_else(|e| e.into_inner()).push(reason);
            }
            Ok(None)
        }
    }

    fn msg(tag: u8, fields: &[Pack]) -> Vec<u8> {
        let mut payload = Vec::new();
        engram_bolt::packstream::encode_struct(tag, fields, &mut payload).expect("encode");
        let mut out = u16::try_from(payload.len()).expect("small").to_be_bytes().to_vec();
        out.extend_from_slice(&payload);
        out.extend_from_slice(&[0, 0]);
        out
    }

    fn map(pairs: &[(&str, &str)]) -> Pack {
        Pack::Value(Value::Map(
            pairs.iter().map(|(k, v)| ((*k).to_string(), Value::Str((*v).into()))).collect(),
        ))
    }

    /// A deferring session past HELLO whose password LOGON was handed over.
    pub(crate) fn handed_over(sec: &Arc<SessionSecurity>) -> (BoltServer, PendingLogon) {
        handed_over_from(sec, "10.0.0.7")
    }

    /// [`handed_over`], from `source`.
    fn handed_over_from(sec: &Arc<SessionSecurity>, source: &str) -> (BoltServer, PendingLogon) {
        let graph = engram_graph::Graph::new(engram_store::Store::new(), Realm(1), Namespace(1));
        let mut s = BoltServer::new(graph);
        s.set_security(Arc::clone(sec));
        s.set_peer_addr(source.into());
        s.set_deferred_logon(true);
        let mut handshake = vec![0x60, 0x60, 0xB0, 0x17, 0x00, 0x00, 0x04, 0x05];
        handshake.extend_from_slice(&[0; 12]);
        s.feed(&handshake).expect("handshake");
        assert!(!s.feed(&msg(0x01, &[map(&[])])).expect("hello").is_empty());
        let logon = msg(0x6A, &[map(&[("scheme", "basic"), ("principal", "alice"), ("credentials", "pw")])]);
        assert!(s.feed(&logon).expect("logon").is_empty(), "answered before its verdict");
        let pending = s.take_pending_logon().expect("handed over");
        (s, pending)
    }

    /// An authenticator that counts the credentials it is asked to verify,
    /// and refuses each.
    #[derive(Default)]
    struct Counts(std::sync::atomic::AtomicUsize);

    impl Authenticator for Counts {
        fn accepts(&self, _: &Credentials<'_>) -> bool {
            true
        }
        fn authenticate(&self, _: &Credentials<'_>, _: u64) -> Result<Principal, AuthError> {
            self.0.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            Err(AuthError::Unauthenticated)
        }
    }

    /// A database stopping answers every LOGON still waiting for a thread
    /// without verifying it: nobody it could be answered to is left, and a
    /// backlog of them — a password's key stretching each, or an identity
    /// provider's round trip — kept the threads running past the close's
    /// wait for them, and the close was reported incomplete.
    #[test]
    fn a_logon_taken_after_a_stop_is_not_verified() {
        let counts = Arc::new(Counts::default());
        let sec = security(Arc::clone(&counts) as Arc<dyn Authenticator>, Arc::new(Failures::default()));
        let ctl = Control::new();
        let pool = AuthPool::start(&ctl, 1, 4, 4);
        ctl.stop();
        let (mut s, pending) = handed_over(&sec);
        let (tx, rx) = std::sync::mpsc::channel();
        pool.submit(
            pending,
            Box::new(move |verdict| {
                let _ = tx.send(verdict);
            }),
        )
        .expect("room to queue it");
        let verdict = rx.recv_timeout(Duration::from_secs(10)).expect("the LOGON is answered");
        assert_eq!(
            counts.0.load(std::sync::atomic::Ordering::Relaxed),
            0,
            "a LOGON taken after the database was told to stop was verified"
        );
        s.deliver_logon(verdict);
        assert!(!s.feed(&[]).expect("the verdict").is_empty(), "refused, as nothing verified it");
        assert!(s.closed(), "nothing was established, so the connection ends");
    }

    /// Session security with `authenticator`, recording to `audit`.
    pub(crate) fn security(authenticator: Arc<dyn Authenticator>, audit: Arc<dyn AuditSink>) -> Arc<SessionSecurity> {
        let rng = engram_crypto::SystemKeyRng::new();
        let dek = engram_crypto::Dek::generate(
            engram_crypto::KeyId::new(Realm(0xFFFF_FFFD), engram_crypto::KeyEpoch(1)),
            &rng,
        )
        .expect("key");
        Arc::new(SessionSecurity {
            authenticator,
            policy: Arc::new(|| Arc::new(PolicySnapshot::new())),
            clock: Arc::new(|| 1_000_000),
            throttle: Arc::new(Mutex::new(LoginThrottle::new(ThrottleConfig::default()))),
            audit,
            bookmarks: Arc::new(BookmarkKey::new(&dek)),
            max_token_lifetime_ms: None,
            default_namespace: Namespace(1),
            admin: None,
            admin_step_up: false,
            prepare: None,
            keys_unavailable: None,
            limits: None,
            certificate_revoked: None,
        })
    }

    /// A panic in an authenticator ends that verification, not the thread
    /// verifying it, and the LOGON is still answered — refused as transient
    /// and its connection closed. The operator's record says what happened:
    /// the verification ended without an answer, not that no thread was free
    /// to verify it.
    #[test]
    fn an_authenticator_that_panics_is_recorded_as_such_and_not_as_a_full_queue() {
        let failures = Arc::new(Failures::default());
        let sec = security(Arc::new(Panics), Arc::clone(&failures) as Arc<dyn AuditSink>);
        let ctl = Control::new();
        let pool = AuthPool::start(&ctl, 1, 4, 4);
        for n in 1..=2 {
            let (mut s, pending) = handed_over(&sec);
            let (tx, rx) = std::sync::mpsc::channel();
            pool.submit(
                pending,
                Box::new(move |verdict| {
                    let _ = tx.send(verdict);
                }),
            )
            .expect("room to queue it");
            let verdict = rx
                .recv_timeout(Duration::from_secs(10))
                .expect("the LOGON is answered, by a thread that survived the last panic");
            s.deliver_logon(verdict);
            assert!(!s.feed(&[]).expect("the verdict").is_empty(), "refused");
            assert!(s.closed(), "nothing was established, so the connection ends");
            let recorded = failures.0.lock().unwrap_or_else(|e| e.into_inner()).clone();
            assert_eq!(
                recorded,
                vec!["the credential's verification ended without an answer".to_string(); n],
                "a panic in an authenticator was recorded as something else"
            );
        }
    }

    /// An authenticator that says it has begun and then waits to be let go,
    /// refusing every credential: the pool's thread is held while it waits.
    struct Waits {
        begun: Mutex<std::sync::mpsc::Sender<()>>,
        go: Mutex<std::sync::mpsc::Receiver<()>>,
    }

    impl Authenticator for Waits {
        fn accepts(&self, _: &Credentials<'_>) -> bool {
            true
        }
        fn authenticate(&self, _: &Credentials<'_>, _: u64) -> Result<Principal, AuthError> {
            let _ = self.begun.lock().unwrap_or_else(|e| e.into_inner()).send(());
            let _ = self.go.lock().unwrap_or_else(|e| e.into_inner()).recv();
            Err(AuthError::Unauthenticated)
        }
    }

    /// One source's LOGONs wait in at most its share of the queue — every
    /// address of an IPv6 /64 one source — and another source's still find
    /// room; a program's own in-process LOGONs are held to the queue's length
    /// alone; and a LOGON a thread has taken no longer holds its source's
    /// place.
    #[test]
    fn a_sources_logons_wait_in_its_share_of_the_queue_and_give_their_places_back() {
        let (begun_tx, begun) = std::sync::mpsc::channel();
        let (go, go_rx) = std::sync::mpsc::channel();
        let sec = security(
            Arc::new(Waits {
                begun: Mutex::new(begun_tx),
                go: Mutex::new(go_rx),
            }),
            Arc::new(Failures::default()),
        );
        let ctl = Control::new();
        let pool = AuthPool::start(&ctl, 1, 8, 2);
        let (verdicts_tx, verdicts) = std::sync::mpsc::channel();
        // The sessions that handed their LOGONs over, kept: a LOGON whose
        // session has ended is not verified at all.
        let mut sessions = Vec::new();
        let mut submit = |sec: &Arc<SessionSecurity>, source: &str| {
            let (s, pending) = handed_over_from(sec, source);
            sessions.push(s);
            let tx = verdicts_tx.clone();
            pool.submit(
                pending,
                Box::new(move |verdict| {
                    let _ = tx.send(verdict);
                }),
            )
            .is_ok()
        };
        // The one thread, held.
        assert!(submit(&sec, "10.0.0.1"));
        begun.recv_timeout(Duration::from_secs(10)).expect("the thread took the LOGON");

        assert!(submit(&sec, "10.0.0.7") && submit(&sec, "10.0.0.7"), "a source's share was refused");
        assert!(!submit(&sec, "10.0.0.7"), "a source's LOGONs waited past its share");
        assert!(submit(&sec, "2001:db8::1") && submit(&sec, "2001:db8::2"), "a source's share was refused");
        assert!(!submit(&sec, "2001:db8::3"), "an address of the same /64 waited past their one share");
        assert!(submit(&sec, "10.0.0.8"), "another source found no room");
        // Five places of eight taken, and the program's own LOGONs held to
        // the other three, past a share.
        let program = engram_authz::uncounted_source("in-process");
        for n in 0..3 {
            assert!(submit(&sec, &program), "the program's LOGON {n} found no room");
        }
        assert!(!submit(&sec, &program), "a LOGON waited past the queue's length");

        // Every LOGON taken and answered: its source's places are free.
        for n in 0..9 {
            let _ = go.send(());
            verdicts
                .recv_timeout(Duration::from_secs(10))
                .unwrap_or_else(|_| panic!("LOGON {n} was never answered"));
        }
        // Under a throttle of its own: the failures above back the name off.
        let afresh = security(Arc::new(Counts::default()), Arc::new(Failures::default()));
        assert!(
            submit(&afresh, "10.0.0.7") && submit(&afresh, "10.0.0.7"),
            "a source's places were not given back"
        );
    }

    /// A source's share is kept to half the queue, whatever share of the
    /// connections not logged on it is given: an operator who raises
    /// `unauthenticated_per_source` for an address many clients share, or
    /// shortens the queue below it, once let that one address fill every
    /// place, and every other address's LOGON was refused until the threads
    /// caught up.
    #[test]
    fn a_source_holds_at_most_half_the_queue_whatever_its_share_of_the_connections() {
        let (begun_tx, begun) = std::sync::mpsc::channel();
        let (go, go_rx) = std::sync::mpsc::channel();
        let sec = security(
            Arc::new(Waits {
                begun: Mutex::new(begun_tx),
                go: Mutex::new(go_rx),
            }),
            Arc::new(Failures::default()),
        );
        let ctl = Control::new();
        // Four places, and a share of the connections twice that.
        let pool = AuthPool::start(&ctl, 1, 4, 8);
        let (verdicts_tx, verdicts) = std::sync::mpsc::channel();
        let mut sessions = Vec::new();
        let mut submit = |source: &str| {
            let (s, pending) = handed_over_from(&sec, source);
            sessions.push(s);
            let tx = verdicts_tx.clone();
            pool.submit(
                pending,
                Box::new(move |verdict| {
                    let _ = tx.send(verdict);
                }),
            )
            .is_ok()
        };
        // The one thread, held.
        assert!(submit("10.0.0.1"));
        begun.recv_timeout(Duration::from_secs(10)).expect("the thread took the LOGON");

        assert!(submit("10.0.0.7") && submit("10.0.0.7"), "a source's share was refused");
        assert!(!submit("10.0.0.7"), "one source's LOGONs held more than half the queue");
        assert!(
            submit("10.0.0.8") && submit("10.0.0.8"),
            "one source's LOGONs left another no room in the queue"
        );
        for n in 0..5 {
            let _ = go.send(());
            verdicts
                .recv_timeout(Duration::from_secs(10))
                .unwrap_or_else(|_| panic!("LOGON {n} was never answered"));
        }
    }

    /// A LOGON refused at its source's share is refused as transient, as one
    /// that finds the queue full is, but recorded as what it was: the threads
    /// may be idle and the queue nearly empty, and the operator's record must
    /// not call one address's share a server out of threads.
    #[test]
    fn a_logon_refused_at_its_sources_share_is_recorded_as_such_and_not_as_a_full_queue() {
        let (begun_tx, begun) = std::sync::mpsc::channel();
        let (go, go_rx) = std::sync::mpsc::channel();
        let failures = Arc::new(Failures::default());
        let sec = security(
            Arc::new(Waits {
                begun: Mutex::new(begun_tx),
                go: Mutex::new(go_rx),
            }),
            Arc::clone(&failures) as Arc<dyn AuditSink>,
        );
        let ctl = Control::new();
        // Two places, of which one source's LOGONs may hold one.
        let pool = AuthPool::start(&ctl, 1, 2, 8);
        let (verdicts_tx, verdicts) = std::sync::mpsc::channel();
        let deliver = || -> Deliver {
            let tx = verdicts_tx.clone();
            Box::new(move |verdict| {
                let _ = tx.send(verdict);
            })
        };
        let mut waiting = Vec::new();
        // The one thread, held, and the first source's share taken.
        let (s, pending) = handed_over_from(&sec, "10.0.0.1");
        waiting.push(s);
        pool.submit(pending, deliver()).expect("room to queue it");
        begun.recv_timeout(Duration::from_secs(10)).expect("the thread took the LOGON");
        let (s, pending) = handed_over_from(&sec, "10.0.0.7");
        waiting.push(s);
        pool.submit(pending, deliver()).expect("room in its source's share");

        let answered = |mut s: BoltServer, verdict: Box<LogonVerdict>| {
            s.deliver_logon(*verdict);
            assert!(!s.feed(&[]).expect("the verdict").is_empty(), "refused");
            assert!(s.closed(), "nothing was established, so the connection ends");
        };
        // Past its source's share, with a place still free in the queue.
        let (s, pending) = handed_over_from(&sec, "10.0.0.7");
        answered(s, pool.submit(pending, deliver()).expect_err("past its source's share"));
        // Another source takes the last place, and the next finds none.
        let (s, pending) = handed_over_from(&sec, "10.0.0.8");
        waiting.push(s);
        pool.submit(pending, deliver()).expect("the queue's last place");
        let (s, pending) = handed_over_from(&sec, "10.0.0.9");
        answered(s, pool.submit(pending, deliver()).expect_err("the queue is full"));

        let recorded = failures.0.lock().unwrap_or_else(|e| e.into_inner()).clone();
        assert_eq!(
            recorded,
            vec![
                "its source's logins hold its share of the authentication queue".to_string(),
                "no thread was free to verify the credential".to_string(),
            ],
            "a refusal at a source's share and one at a full queue were recorded as each other"
        );
        for n in 0..3 {
            let _ = go.send(());
            verdicts
                .recv_timeout(Duration::from_secs(10))
                .unwrap_or_else(|_| panic!("LOGON {n} was never answered"));
        }
    }
}
