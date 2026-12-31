//! The transactions a server runs, as `SHOW TRANSACTIONS` lists them and
//! `TERMINATE TRANSACTIONS` stops them.
//!
//! Nothing is kept beside the registry: a transaction is what a connection's
//! place holds, the one its BEGIN opened or the one its running statement is.
//! A place says what it holds under its own lock, which a statement takes only
//! as it starts and as it ends, so neither statement waits for one that runs,
//! nor one that runs for either.
//!
//! Who may see a transaction is not decided here ([`crate::server`]'s
//! `transactions`): the one who asks says of each, by its realm and its
//! identity alone, before anything else of it is looked at.

use std::sync::Weak;

use super::ends::{LetsGo, On};
use super::{Arc, Now, Realm, Standing, StatementHandle, StatementRegistry, StopReason};

/// What a session says of itself, once for all its statements: made again
/// only when one of these changes.
pub(crate) struct Told {
    /// Its connection's id, as HELLO answered it.
    pub(crate) connection: String,
    /// Where its client is.
    pub(crate) address: Option<String>,
    /// The name of the database it uses.
    pub(crate) database: String,
    /// The namespace that database is of, where it is not the namespace's own
    /// graph and its name is its tenant's.
    pub(crate) of: Option<(Realm, engram_key::Namespace)>,
    /// The graph its statements run on, asked as a text of theirs is shown
    /// whether it encrypts anything. Weak: a listing keeps no graph open.
    pub(crate) graph: Weak<engram_graph::Graph>,
}

impl std::fmt::Debug for Told {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Told").field("connection", &self.connection).finish_non_exhaustive()
    }
}

/// A running statement's text.
#[derive(Clone)]
pub(crate) struct Says {
    /// The text, or as much of it as a listing shows.
    pub(crate) text: Arc<str>,
    /// Whether it reads another namespace than its session's own.
    pub(crate) reads_elsewhere: bool,
    /// The graphs it stands on: a drop of one of them stops it. `None` for one that
    /// administers.
    pub(crate) on: Option<Arc<On>>,
}

/// Never the text: it is its client's.
impl std::fmt::Debug for Says {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Says").finish_non_exhaustive()
    }
}

/// The transaction a connection's BEGIN opened, until it ends.
#[derive(Debug)]
pub(super) struct Open {
    n: u64,
    started_ms: u64,
    realm: Realm,
    standing: Option<Arc<Standing>>,
    /// It was terminated: whatever comes next of it is answered so.
    pub(super) terminated: bool,
    /// Its COMMIT has begun.
    closing: bool,
    /// The graph it stands on, whose drop ends it.
    pub(super) on: Arc<On>,
    /// How it is let go of where it stands idle.
    pub(super) lets_go: LetsGo,
}

impl Open {
    /// Whether its COMMIT has begun.
    pub(super) fn is_closing(&self) -> bool {
        self.closing
    }
}

impl Now {
    /// The number of the transaction the statement starting now is in: the
    /// open one's, or its own.
    pub(super) fn transaction_of_the_next(&mut self) -> u64 {
        match self.open.as_ref() {
            Some(open) => open.n,
            None => {
                self.transactions += 1;
                self.transactions
            }
        }
    }
}

/// An explicit transaction, listed until this drops.
#[derive(Debug)]
pub(crate) struct OpenTransaction {
    handle: Arc<StatementHandle>,
    n: u64,
}

impl OpenTransaction {
    /// Whether it was terminated.
    pub(crate) fn terminated(&self) -> bool {
        self.handle.lock().open.as_ref().is_some_and(|o| o.n == self.n && o.terminated)
    }

    /// Its COMMIT begins: from here it cannot be terminated, unless it was.
    pub(crate) fn closes(&self) {
        let mut now = self.handle.lock();
        if let Some(open) = now.open.as_mut().filter(|o| o.n == self.n && !o.terminated) {
            open.closing = true;
        }
    }
}

impl Drop for OpenTransaction {
    fn drop(&mut self) {
        let leaves = {
            let mut now = self.handle.lock();
            if now.open.as_ref().is_some_and(|o| o.n == self.n) {
                now.open = None;
            }
            now.done()
        };
        if leaves {
            self.handle.leave();
        }
    }
}

/// A transaction, as its place held it when it was looked at.
#[derive(Debug)]
pub(crate) struct Seen {
    handle: Arc<StatementHandle>,
    n: u64,
    /// Its id, which tells nothing of how many there are.
    pub(crate) id: String,
    pub(crate) told: Arc<Told>,
    pub(crate) realm: Realm,
    pub(crate) standing: Option<Arc<Standing>>,
    /// When it started, on the registry's clock.
    pub(crate) started_ms: u64,
    /// The statement it runs now.
    pub(crate) running: Option<Ran>,
    /// Why it is being stopped, once it is.
    pub(crate) stopped: Option<StopReason>,
    pub(crate) closing: bool,
}

/// The statement a transaction runs.
#[derive(Debug)]
pub(crate) struct Ran {
    pub(crate) id: String,
    pub(crate) started_ms: u64,
    /// `None`: it did not say.
    pub(crate) says: Option<Says>,
}

/// What became of a `TERMINATE`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Terminated {
    /// It stops, or was being stopped.
    Stops,
    /// Its COMMIT had begun.
    Closing,
    /// It had ended.
    Gone,
}

/// The key a registry's ids are made under.
pub(super) type IdKey = [u8; 32];

/// The number an id shows for the `n`th `of` a connection: 63 bits of a keyed
/// hash, so ids stand in no order and say neither how many there are nor which
/// connection one is of.
fn number(key: &IdKey, of: &'static [u8], connection: u64, n: u64) -> u64 {
    let mut h = blake3::Hasher::new_keyed(key);
    h.update(of);
    h.update(&connection.to_le_bytes());
    h.update(&n.to_le_bytes());
    let mut word = [0u8; 8];
    word.copy_from_slice(&h.finalize().as_bytes()[..8]);
    u64::from_le_bytes(word) >> 1
}

impl StatementHandle {
    /// The session of this place is `told`, and the statement it runs now says
    /// `says`. The statement's own thread calls it, once it has begun.
    pub(crate) fn says(&self, told: &Arc<Told>, says: Says) {
        let mut now = self.lock();
        now.is_of(told);
        if let Some(running) = now.running.as_mut() {
            running.says = Some(says);
        }
    }

    fn seen<T>(self: &Arc<Self>, key: &IdKey, shown: &impl Fn(Realm, Option<&Standing>) -> Option<T>) -> Option<(Seen, T)> {
        let now = self.lock();
        let running = now.running.as_ref();
        let shown = match (now.open.as_ref(), running) {
            (Some(o), _) => shown(o.realm, o.standing.as_deref()),
            (None, Some(r)) => shown(r.realm, r.standing.as_deref()),
            (None, None) => None,
        }?;
        let told = Arc::clone(now.told.as_ref()?);
        let stopped = running.and_then(|_| self.stopped());
        let (n, started_ms, realm, standing, stopped, closing) = match (now.open.as_ref(), running) {
            (Some(o), _) => {
                let stopped = stopped.or(o.terminated.then_some(StopReason::Terminated));
                (o.n, o.started_ms, o.realm, o.standing.clone(), stopped, o.closing)
            }
            (None, Some(r)) => (r.transaction, r.started_ms, r.realm, r.standing.clone(), stopped, false),
            (None, None) => return None,
        };
        // A COMMIT is registered as a statement is, and is none.
        let running = running.filter(|_| !closing).map(|r| Ran {
            id: format!("query-{}", number(key, b"query", self.connection, now.statements)),
            started_ms: r.started_ms,
            says: r.says.clone(),
        });
        drop(now);
        let seen = Seen {
            handle: Arc::clone(self),
            n,
            id: format!("{}-transaction-{}", told.database, number(key, b"transaction", self.connection, n)),
            told,
            realm,
            standing,
            started_ms,
            running,
            stopped,
            closing,
        };
        Some((seen, shown))
    }
}

impl Now {
    fn is_of(&mut self, told: &Arc<Told>) {
        if !self.told.as_ref().is_some_and(|t| Arc::ptr_eq(t, told)) {
            self.told = Some(Arc::clone(told));
        }
    }
}

impl Seen {
    /// Its id with no database's name in it, for whoever is not told one: the
    /// number alone tells it from every other.
    pub(crate) fn id_unnamed(&self) -> String {
        match self.id.rsplit_once("-transaction-") {
            Some((_, n)) if self.told.of.is_some() => format!("database-transaction-{n}"),
            _ => self.id.clone(),
        }
    }
    /// Stop it, by the stop every statement has: the one it runs hears it at
    /// its next checkpoint, and an open transaction takes nothing more. Not
    /// another its connection has begun since it was seen.
    pub(crate) fn terminate(&self) -> Terminated {
        let mut now = self.handle.lock();
        if let Some(open) = now.open.as_mut().filter(|o| o.n == self.n) {
            if open.closing {
                return Terminated::Closing;
            }
            open.terminated = true;
        } else if now.running.as_ref().is_none_or(|r| r.transaction != self.n) {
            return Terminated::Gone;
        }
        self.handle.stop_running(&now, StopReason::Terminated);
        Terminated::Stops
    }
}

impl StatementRegistry {
    /// The registry, its transactions' ids made under `key`, which is drawn at
    /// random for each start of a server. One with no key lists none.
    #[must_use]
    pub fn with_transaction_ids(mut self, key: [u8; 32]) -> StatementRegistry {
        self.ids = Some(key);
        self
    }

    /// The transactions there are now that `shown` answers for, each with what
    /// it answered, oldest first; `None` from a registry with no key for their
    /// ids. Any other is let go of at once: no id is made of it, and nothing of
    /// it copied. One shard's lock is held at a time, and only while its places
    /// are copied out.
    pub(crate) fn transactions<T>(&self, shown: impl Fn(Realm, Option<&Standing>) -> Option<T>) -> Option<Vec<(Seen, T)>> {
        let key = self.ids.as_ref()?;
        let mut all = Vec::new();
        for shard in &self.shards {
            let places: Vec<Arc<StatementHandle>> =
                shard.lock().unwrap_or_else(|e| e.into_inner()).connections.values().map(Arc::clone).collect();
            all.extend(places.iter().filter_map(|place| place.seen(key, &shown)));
        }
        all.sort_by(|(a, _), (b, _)| (a.started_ms, &a.id).cmp(&(b.started_ms, &b.id)));
        Some(all)
    }

    /// `connection` opened a transaction, for a session that keeps its place in
    /// `place` ([`StatementRegistry::begin_at`]): listed, and stopped by a
    /// `TERMINATE`, until what this answers drops.
    pub(crate) fn opened(
        self: &Arc<Self>,
        place: &mut Option<Arc<StatementHandle>>,
        connection: u64,
        realm: Realm,
        standing: Option<Arc<Standing>>,
        told: &Arc<Told>,
        (on, lets_go): (Arc<On>, LetsGo),
    ) -> OpenTransaction {
        let started_ms = self.now_ms();
        loop {
            let handle = match place.as_ref().filter(|h| h.connection == connection) {
                Some(h) => Arc::clone(h),
                None => Arc::clone(place.insert(self.place(connection))),
            };
            let mut now = handle.lock();
            if !now.registered {
                drop(now);
                *place = None;
                continue;
            }
            now.is_of(told);
            now.transactions += 1;
            let n = now.transactions;
            now.open = Some(Open { n, started_ms, realm, standing, terminated: false, closing: false, on, lets_go });
            drop(now);
            return OpenTransaction { handle, n };
        }
    }
}
