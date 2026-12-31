//! The statement-wide type check's report mode (ledger L-2366): each statement a session runs is given the verdict
//! Neo4j's compiler would give it ([`engram_cypher::typecheck::check`]), and one that Neo4j would refuse before it
//! runs is counted and named in the log. NOTHING A CLIENT SEES CHANGES: the statement runs as it would without the
//! check, and its answer is the same. This is how the check is soaked under real traffic before anything refuses on it.
//!
//! - A verdict depends on the statement's text and its parameters' types (a value's type, as Neo4j's compiler types
//!   it: [`engram_cypher::typecheck::param_type`]), so it is kept by that pair: by a BLAKE3 digest of the text and the
//!   parameters' names and types, never a value. A statement run again with parameters of the same types costs the
//!   digest and a lookup. The digest is a fixed 32 bytes however long the text and the names a client sends, and no
//!   client can make another text's digest to be given its verdict.
//! - THE VERDICTS ARE THE CONNECTION'S OWN ([`Verdicts`], one in each session): no connection is answered from
//!   another's, so no client learns from a verdict's cost what another client ran, and none can make another's
//!   verdicts be let go of. They are let go of when the connection logs on as another principal, kept at most
//!   [`VERDICTS_PER_CONNECTION`], and never kept for a namespace whose keys are destroyed (as the statement cache
//!   keeps nothing there).
//! - [`WOULD_REFUSE`] counts every execution the check would refuse, not every text: the soak needs how many requests
//!   would have failed.
//! - The log line names the statement by its shape's digest, the site, and the types the check found there: no text of
//!   the statement, and no value of a parameter. A digest is named at most once every [`LOG_EVERY_US`] microseconds of
//!   the server's clock, since distinct texts cost a client nothing to mint; the count counts every one. Which digests
//!   were named lately is the one thing every session shares ([`TypeCheck`]): it shapes the operator's log alone.
//! - The check itself cannot refuse anything here, and it cannot fail the statement: it is bounded, and a panic in it
//!   is caught, counted ([`FAILED`]), named by the digest alone, and the statement passes.
//!
//! The refusing mode answers the same verdict to the client instead (`refuse`).

use std::collections::BTreeMap;
use std::sync::Mutex;
use std::sync::atomic::{AtomicU64, Ordering};

use engram_cypher::typecheck::{self, Mismatch, Ty};
use engram_cypher::{Stmt, Value};

mod refuse;

/// Executions the check would refuse, in report mode, since the process started.
pub static WOULD_REFUSE: AtomicU64 = AtomicU64::new(0);

/// Verdicts the check worked out afresh, a text and its parameters' types its connection had not seen (or had let go
/// of since).
pub static VERDICTS_CHECKED: AtomicU64 = AtomicU64::new(0);

/// Checks that panicked: caught, and the statement passed.
pub static FAILED: AtomicU64 = AtomicU64::new(0);

/// How many verdicts a connection keeps, each its 32-byte key and a word of verdict: past it, all of them are let go
/// of at once.
pub const VERDICTS_PER_CONNECTION: usize = 256;

/// How long a digest the log has named waits before it is named again: a minute of the server's clock.
pub const LOG_EVERY_US: u64 = 60_000_000;

/// How many digests the log's rate remembers: past it, all are let go of at once.
const DIGESTS_REMEMBERED: usize = 4_096;

/// A verdict's key: the BLAKE3 digest of the text and each parameter's name and type, in name order. No value is in
/// it.
type Key = [u8; 32];

/// The key of `text` run with `params`: each part length-prefixed, so no two different pairs run together alike.
fn key_of(text: &str, params: &BTreeMap<String, Value>) -> Key {
    let mut h = blake3::Hasher::new();
    h.update(b"engram-type-check-verdict-v1\0");
    h.update(&(text.len() as u64).to_le_bytes());
    h.update(text.as_bytes());
    for (name, v) in params {
        h.update(&(name.len() as u64).to_le_bytes());
        h.update(name.as_bytes());
        h.update(&typecheck::param_type(v).tag().to_le_bytes());
    }
    *h.finalize().as_bytes()
}

/// What the check said of a text and its parameters' types.
#[derive(Clone)]
enum Verdict {
    /// Neo4j's compiler would take it.
    Passes,
    /// Neo4j's compiler would refuse it, here and for this.
    WouldRefuse(Box<Mismatch>),
    /// The check panicked on it: it passes, and is not checked again on this connection.
    Failed,
}

/// One connection's verdicts, which no other connection reads ([`crate::server::BoltServer`] holds its own).
#[derive(Default)]
pub struct Verdicts {
    kept: BTreeMap<Key, Verdict>,
    /// The principal they were reached under, by issuer and subject: another's LOGON lets them all go.
    whose: Option<(String, String)>,
}

impl Verdicts {
    /// None kept.
    #[must_use]
    pub fn new() -> Verdicts {
        Verdicts::default()
    }

    /// How many are kept.
    #[must_use]
    pub fn len(&self) -> usize {
        self.kept.len()
    }

    /// Whether none is.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.kept.is_empty()
    }

    /// Let every one go.
    pub fn clear(&mut self) {
        self.kept.clear();
        self.whose = None;
    }
}

/// The check's shared part, one for the server ([`crate::server::BoltServer::set_type_check`]): which digests the log
/// named lately, so one is named once a minute however many sessions run it, and whether a statement it would refuse
/// is refused ([`TypeCheck::refusing`]) or only reported. No verdict is in it.
#[derive(Default)]
pub struct TypeCheck {
    logged: Mutex<BTreeMap<u64, u64>>,
    refuses: bool,
}

impl TypeCheck {
    /// A report mode with nothing named yet.
    #[must_use]
    pub fn new() -> TypeCheck {
        TypeCheck::default()
    }

    /// The verdict for `stmt`, parsed from `text`, run with `params` by the principal `whose` (issuer and subject;
    /// `None` without one), from the connection's own `verdicts`, kept there when `keep`; counted, and named in the
    /// log by `digest` when the check would refuse it or failed on it. `now_us` is the server's clock, if it has one.
    /// Changes nothing the statement does, and returns nothing a session could act on.
    #[allow(clippy::too_many_arguments)]
    pub fn report(
        &self,
        verdicts: &mut Verdicts,
        whose: Option<(&str, &str)>,
        keep: bool,
        text: &str,
        stmt: &Stmt,
        params: &BTreeMap<String, Value>,
        digest: impl FnOnce() -> u64,
        now_us: Option<u64>,
    ) {
        match self.verdict(verdicts, whose, keep, text, stmt, params) {
            Verdict::Passes => {}
            Verdict::WouldRefuse(m) => {
                WOULD_REFUSE.fetch_add(1, Ordering::Relaxed);
                let digest = digest();
                if self.due(digest, now_us) {
                    // The site and the types are the check's own words; the statement is named by its digest alone.
                    engram_observe::log_warn!(
                        "[bolt] type check (report): statement {digest:016x} would be refused before it runs, as \
                         Neo4j's compiler refuses it: at {}, {}",
                        m.site, m.got
                    );
                }
            }
            Verdict::Failed => {
                let digest = digest();
                if self.due(digest, now_us) {
                    engram_observe::log_warn!(
                        "[bolt] type check (report): the check failed on statement {digest:016x}, which runs as it \
                         would without it (engram_bolt_type_check_failed_total)"
                    );
                }
            }
        }
    }

    /// The verdict for `stmt`, parsed from `text`, run with `params` by the principal `whose`: the one the
    /// connection's `verdicts` hold, or worked out now and kept there when `keep`.
    fn verdict(
        &self,
        verdicts: &mut Verdicts,
        whose: Option<(&str, &str)>,
        keep: bool,
        text: &str,
        stmt: &Stmt,
        params: &BTreeMap<String, Value>,
    ) -> Verdict {
        if verdicts.whose.as_ref().map(|(i, s)| (i.as_str(), s.as_str())) != whose {
            verdicts.kept.clear();
            verdicts.whose = whose.map(|(i, s)| (i.to_string(), s.to_string()));
        }
        let key = key_of(text, params);
        if let Some(v) = verdicts.kept.get(&key) {
            return v.clone();
        }
        VERDICTS_CHECKED.fetch_add(1, Ordering::Relaxed);
        let typed: BTreeMap<String, Ty> = params.iter().map(|(k, v)| (k.clone(), typecheck::param_type(v))).collect();
        let v = match checked(stmt, &typed) {
            Some(Ok(())) => Verdict::Passes,
            Some(Err(m)) => Verdict::WouldRefuse(Box::new(m)),
            None => {
                FAILED.fetch_add(1, Ordering::Relaxed);
                Verdict::Failed
            }
        };
        if keep {
            if verdicts.kept.len() >= VERDICTS_PER_CONNECTION {
                verdicts.kept.clear();
            }
            verdicts.kept.insert(key, v.clone());
        }
        v
    }

    /// Whether `digest` is to be named now: not named in the last [`LOG_EVERY_US`], or never.
    fn due(&self, digest: u64, now_us: Option<u64>) -> bool {
        let mut logged = self.logged.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        if logged.len() >= DIGESTS_REMEMBERED {
            logged.clear();
        }
        match (logged.get(&digest), now_us) {
            (Some(&at), Some(now)) if now.saturating_sub(at) < LOG_EVERY_US => false,
            (Some(_), None) => false,
            _ => {
                logged.insert(digest, now_us.unwrap_or(0));
                true
            }
        }
    }
}

/// The check, a panic in it caught: `None` when it panicked.
fn checked(stmt: &Stmt, typed: &BTreeMap<String, Ty>) -> Option<Result<(), Mismatch>> {
    std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        #[cfg(test)]
        assert!(!PANIC_FOR_TEST.with(std::cell::Cell::get), "the type check's panic, put in by a test");
        typecheck::check(stmt, typed)
    }))
    .ok()
}

#[cfg(test)]
thread_local! {
    static PANIC_FOR_TEST: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

/// Make the check panic on this thread while `on`: for the tests that show a panic in it fails no statement.
#[cfg(test)]
pub(crate) fn panic_in_the_check_for_test(on: bool) {
    PANIC_FOR_TEST.with(|p| p.set(on));
}
