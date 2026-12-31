//! One place a thread starts, and one way every thread is asked to stop.
//!
//! # Why this exists
//!
//! The server was written to run until its process ended. Every loop was
//! unconditional, every thread detached, and the one stop there was — a
//! termination signal — ended the process where it stood. That is a fair
//! shape for a binary and the wrong one for a library: an application that
//! embeds the database has to be able to close it, open it again, and keep
//! running, and it cannot do that over threads nobody can join and a data
//! directory whose lock is only ever released by `exit`.
//!
//! A [`Control`] is what one running database shares with every thread it
//! starts:
//!
//! * [`Control::spawn`] is the only place a thread is created, so every one
//!   of them is on the list a stop joins — and a spawn that fails is an
//!   error its caller sees rather than an `expect`. A thread that ends by a
//!   panic is reported by name, counted, and — one the database cannot run
//!   without — named by the health check from then on
//!   ([`Control::ended_by_a_panic`]).
//! * [`Control::wait`] is what a periodic thread sleeps in. It returns early,
//!   saying so, when a stop is asked, so "every thirty seconds" never means
//!   "up to thirty seconds after the database was told to close".
//! * The connection table lets a stop end a reader that is blocked in
//!   `read` on a socket its client has gone quiet on.
//! * The fatal policy decides what a failure the store cannot recover from
//!   — a WAL `fsync` that did not happen — does: end the process, as the
//!   server binary always has, or POISON this one database, so the
//!   application embedding it is told and goes on. A process that ends
//!   through a stop of its own ([`Control::set_abort_by`]: the binary's,
//!   which finishes the database and releases its data directory's lock)
//!   is asked to stop, rather than aborted where it stands.

use std::collections::BTreeMap;
use std::net::{SocketAddr, TcpStream};
use std::sync::atomic::{AtomicBool, AtomicU8, AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, Instant};

/// The default for [`Control::handoff_spin`]: a few tens of microseconds of
/// looking on current hardware, which covers a small statement and is
/// given up long before a large one would have finished.
pub const DEFAULT_HANDOFF_SPIN: u32 = 4_000;

/// What a failure the store cannot recover from does.
///
/// The failure in question is a durability one: records were appended, were
/// visible to readers on every worker, and could not be made durable. No
/// statement may be answered after that — a reply could vouch for data a
/// restart will not have.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FatalPolicy {
    /// End the process, so a restart recovers the durable prefix. What the
    /// server binary does: a process that stayed up refusing everything
    /// would still pass a liveness probe.
    Abort,
    /// Mark this database poisoned: the replies of the failed batch are
    /// withheld and their connections closed, every later statement is
    /// refused, and the process goes on. What an embedding wants: losing a
    /// disk is not the application's reason to die.
    Poison,
}

/// The shared stop, thread list, connection table and fatal state of one
/// running database. See the module documentation.
pub struct Control {
    /// Set by a stop. Shared, so work that reads a flag of its own between
    /// its batches reads this one ([`Control::stop_flag`]).
    stop: Arc<AtomicBool>,
    latch: Mutex<()>,
    cv: Condvar,
    threads: Mutex<Vec<(String, std::thread::JoinHandle<()>)>>,
    conns: Mutex<BTreeMap<u64, Conn>>,
    listeners: Mutex<Vec<SocketAddr>>,
    spawn_failure: Mutex<Option<String>>,
    stop_poll_ms: AtomicU64,
    handoff_spin: std::sync::atomic::AtomicU32,
    /// How long the group-commit flusher holds each sync back before it
    /// runs, in microseconds ([`Control::delay_group_commit_syncs`]); none
    /// unless a test asks.
    group_commit_sync_delay_us: AtomicU64,
    /// Threads spinning for a hand-off right now, and the most that may
    /// ([`Control::spin_permit`]). Alone on its line: callers and workers
    /// write it at every in-process statement, and every thread reads the
    /// spin and the poison flag beside it at every message.
    spinners: crate::Alone<std::sync::atomic::AtomicUsize>,
    spin_limit: usize,
    fatal: AtomicU8,
    poisoned: AtomicBool,
    poison_reason: Mutex<Option<String>>,
    /// What the storage's owner does when the database is poisoned
    /// ([`Control::set_on_poison`]).
    on_poison: Mutex<Option<PoisonHook>>,
    next_connection: AtomicU64,
    /// How [`FatalPolicy::Abort`] ends the process, when it has a way other
    /// than `abort()` ([`Control::set_abort_by`]).
    abort_by: Mutex<Option<Arc<AbortBy>>>,
    /// What this database's certificate reloads have done, and the wait for
    /// the next one ([`Control::wait_for_tls_reload`]).
    tls_reloads: Mutex<TlsReloads>,
    tls_reloaded: Condvar,
    /// The threads the database cannot run without that ended by a panic
    /// ([`Control::ended_by_a_panic`]): shared with each such thread, which
    /// adds its own name as it ends.
    ended: Arc<Mutex<Vec<String>>>,
    /// What a stop wakes besides the control's own waits: the threads that
    /// wait on a condition of their own ([`Control::wake_at_stop`]). Taken
    /// by the first stop.
    wakers: Mutex<Vec<Waker>>,
    /// What this database's backup rounds and its paged merges know of each
    /// other.
    rounds: Arc<crate::backup_rounds::Rounds>,
}

/// What wakes a thread waiting on a condition of its own at a stop.
type Waker = Box<dyn Fn() + Send + Sync>;

/// What one database's TLS certificates have done since its boot. The
/// process's `engram_server_tls_reloads_total` and
/// `engram_server_tls_reloads_refused_total` add up every database the
/// process runs; these counts are this database's own.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct TlsReloads {
    /// Replacements loaded: new handshakes are served them.
    pub loaded: u64,
    /// Replacements refused: the previous certificate kept serving.
    pub refused: u64,
}

/// What ends a process under [`FatalPolicy::Abort`], given the failure's
/// reason.
type AbortBy = dyn Fn(&str) + Send + Sync;

/// What a poisoning runs, with its reason.
type PoisonHook = Box<dyn Fn(&str) + Send + Sync>;

impl std::fmt::Debug for Control {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Control")
            .field("stopping", &self.stopping())
            .field("poisoned", &self.poisoned())
            .field("threads", &self.thread_names())
            .finish()
    }
}

impl Default for Control {
    fn default() -> Self {
        Control {
            stop: Arc::new(AtomicBool::new(false)),
            latch: Mutex::new(()),
            cv: Condvar::new(),
            threads: Mutex::new(Vec::new()),
            conns: Mutex::new(BTreeMap::new()),
            listeners: Mutex::new(Vec::new()),
            spawn_failure: Mutex::new(None),
            stop_poll_ms: AtomicU64::new(500),
            handoff_spin: std::sync::atomic::AtomicU32::new(DEFAULT_HANDOFF_SPIN),
            group_commit_sync_delay_us: AtomicU64::new(0),
            spinners: crate::Alone::new(std::sync::atomic::AtomicUsize::new(0)),
            // Half the cores, and never none: the other half is what the
            // threads being waited for run on. The cores this process may
            // use, not the machine's: on Windows the standard library's
            // count ignores an affinity mask (`crate::available_cpus`).
            spin_limit: (crate::available_cpus() / 2).max(1),
            fatal: AtomicU8::new(0),
            poisoned: AtomicBool::new(false),
            poison_reason: Mutex::new(None),
            on_poison: Mutex::new(None),
            next_connection: AtomicU64::new(0),
            abort_by: Mutex::new(None),
            tls_reloads: Mutex::new(TlsReloads::default()),
            tls_reloaded: Condvar::new(),
            ended: Arc::default(),
            wakers: Mutex::new(Vec::new()),
            rounds: Arc::default(),
        }
    }
}

fn lock<T>(m: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

/// Report that the thread `thread` ended by a panic that said `said`:
/// counted, and logged naming it — always for one the database cannot run
/// without (`ended`, to which it is added), and for any other, a
/// connection's reader or writer among them, for the first five of a
/// process and every thousandth after, as a wire refusal is. What a panic
/// says can carry what a client sent: escaped.
fn ended_by_a_panic(thread: &str, said: &(dyn std::any::Any + Send), ended: Option<&Mutex<Vec<String>>>) {
    let n = crate::counters::THREADS_ENDED_BY_A_PANIC.fetch_add(1, Ordering::Relaxed) + 1;
    let what = said
        .downcast_ref::<String>()
        .map(String::as_str)
        .or_else(|| said.downcast_ref::<&str>().copied())
        .unwrap_or("a panic that said nothing printable");
    let what = engram_observe::escape_for_log(what);
    match ended {
        Some(ended) => {
            lock(ended).push(thread.to_string());
            engram_observe::log_error!(
                "[engram-server] the `{thread}` thread panicked and has ended: {what}; the database goes on \
                 without it, its health check reports it, and it runs again only once the database is started \
                 again (#{n})"
            );
        }
        None if n <= 5 || n.is_multiple_of(1000) => {
            engram_observe::log_error!("[engram-server] the `{thread}` thread panicked and has ended: {what} (#{n})");
        }
        None => {}
    }
}

impl Control {
    /// A control with nothing started, the [`FatalPolicy::Abort`] policy and
    /// no stop asked.
    pub fn new() -> Arc<Control> {
        Arc::new(Control::default())
    }

    /// Start a thread that a stop will join.
    ///
    /// `stack` is its stack size, for the engine threads that parse
    /// (`engram_cypher::MIN_PARSER_STACK_BYTES`); `None` is the default.
    /// A failed spawn is returned, never unwrapped: the caller decides
    /// whether the database can run without the thread.
    ///
    /// A panic that ends the thread is caught where the thread began, after
    /// it has unwound, and reported: logged through the log sink naming the
    /// thread and what it said, and counted
    /// (`counters::THREADS_ENDED_BY_A_PANIC`). It is not started again.
    pub fn spawn_sized<F: FnOnce() + Send + 'static>(
        &self,
        name: impl Into<String>,
        stack: Option<usize>,
        f: F,
    ) -> std::io::Result<()> {
        self.spawn_reported(name.into(), stack, None, f)
    }

    /// [`Control::spawn_sized`], a panic that ends the thread added to
    /// `ended` when the database cannot run without it.
    fn spawn_reported<F: FnOnce() + Send + 'static>(
        &self,
        name: String,
        stack: Option<usize>,
        ended: Option<Arc<Mutex<Vec<String>>>>,
        f: F,
    ) -> std::io::Result<()> {
        let mut b = std::thread::Builder::new().name(name.clone());
        if let Some(bytes) = stack {
            b = b.stack_size(bytes);
        }
        let thread = name.clone();
        // Started by a traced thread, it records into that thread's trace
        // (ledger L-1774): the server refuses on the threads it starts, and
        // its floor test traces the thread that starts the server. Outside a
        // trace the carry holds nothing.
        let carry = engram_observe::carry();
        let handle = b.spawn(move || {
            if let Err(said) = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| carry.run(f))) {
                ended_by_a_panic(&thread, said.as_ref(), ended.as_deref());
            }
        })?;
        let mut threads = lock(&self.threads);
        // Finished threads are dropped from the list as it grows, so a
        // server that opens a connection a second for a year does not keep
        // sixty million handles: a connection's two threads are joined here.
        if threads.len() >= 64 && threads.len().is_power_of_two() {
            let (done, live): (Vec<_>, Vec<_>) = std::mem::take(&mut *threads)
                .into_iter()
                .partition(|(_, h)| h.is_finished());
            for (_, h) in done {
                let _ = h.join();
            }
            *threads = live;
        }
        threads.push((name, handle));
        Ok(())
    }

    /// [`Control::spawn_sized`] with the default stack.
    pub fn spawn<F: FnOnce() + Send + 'static>(
        &self,
        name: impl Into<String>,
        f: F,
    ) -> std::io::Result<()> {
        self.spawn_sized(name, None, f)
    }

    /// Start a thread the database cannot run without, deep inside a boot
    /// that has no error path at the call site. A failure is KEPT, and
    /// [`Control::spawn_failure`] — which the boot checks before it says the
    /// database is open — returns it. Never an `expect`: an embedding's
    /// process is not the database's to end. A panic that ends it is
    /// reported as [`Control::spawn_sized`] reports one, and the thread is
    /// named by [`Control::ended_by_a_panic`] from then on.
    pub fn must_spawn<F: FnOnce() + Send + 'static>(
        &self,
        name: impl Into<String>,
        stack: Option<usize>,
        f: F,
    ) {
        let name = name.into();
        if let Err(e) = self.spawn_reported(name.clone(), stack, Some(Arc::clone(&self.ended)), f) {
            let mut slot = lock(&self.spawn_failure);
            if slot.is_none() {
                *slot = Some(format!("the `{name}` thread could not be started: {e}"));
            }
        }
    }

    /// The first [`Control::must_spawn`] that failed, if any did.
    pub fn spawn_failure(&self) -> Option<String> {
        lock(&self.spawn_failure).clone()
    }

    /// The threads started by [`Control::must_spawn`] — ones the database
    /// cannot run without — that have ended by a panic, by name, in the
    /// order they ended. Such a thread is not started again: what it did
    /// (maintenance, statistics, a refresh, a watchdog) is not done until
    /// the database is started again, and the health check says so.
    pub fn ended_by_a_panic(&self) -> Vec<String> {
        lock(&self.ended).clone()
    }

    /// Whether a stop has been asked.
    pub fn stopping(&self) -> bool {
        self.stop.load(Ordering::Acquire)
    }

    /// The flag a stop sets, for work that cannot ask [`Control::stopping`]
    /// where it would stop: the column rewrites the `backfill-resume` thread
    /// runs read it between their batches as a statement's flag
    /// ([`engram_graph::with_cancel`]), so a stop ends one at its next batch
    /// rather than at its end (L-1542).
    pub(crate) fn stop_flag(&self) -> Arc<AtomicBool> {
        Arc::clone(&self.stop)
    }

    /// What this database's backup rounds and its paged merges know of each
    /// other.
    pub(crate) fn rounds(&self) -> &Arc<crate::backup_rounds::Rounds> {
        &self.rounds
    }

    /// Sleep for `d`, or until a stop is asked. Returns `true` when the
    /// thread should end — a stop was asked, before or during the wait.
    ///
    /// The periodic threads' one sleep: a timer that used `thread::sleep`
    /// would hold a close up for its whole period.
    pub fn wait(&self, d: Duration) -> bool {
        let deadline = Instant::now() + d;
        let mut guard = lock(&self.latch);
        loop {
            if self.stopping() {
                return true;
            }
            let now = Instant::now();
            if now >= deadline {
                return false;
            }
            guard = self
                .cv
                .wait_timeout(guard, deadline - now)
                .unwrap_or_else(|e| e.into_inner())
                .0;
        }
    }

    /// Ask every thread to stop: the flag is set, every [`Control::wait`]
    /// returns, every thread that waits on a condition of its own is woken
    /// ([`Control::wake_at_stop`]), and every listener registered with
    /// [`Control::register_listener`] is woken out of its `accept` by a
    /// connection to itself. Idempotent.
    pub fn stop(&self) {
        {
            let _guard = lock(&self.latch);
            self.stop.store(true, Ordering::Release);
        }
        self.cv.notify_all();
        // Taken, so each is called once and nothing it holds outlives the
        // stop here.
        let wakers = std::mem::take(&mut *lock(&self.wakers));
        for wake in wakers {
            wake();
        }
        self.wake_listeners();
    }

    /// Have a stop call `wake`, for a thread that waits on a condition of
    /// its own rather than in [`Control::wait`]: a stop notified nothing
    /// else, so such a thread saw it only when its wait next ran out, a
    /// [`Control::stop_poll`] later, and a close waited that long for it
    /// (ledger L-1672). `wake` takes the lock the thread waits under before
    /// it notifies, so a thread between its look at [`Control::stopping`]
    /// and its wait is not missed. Called at once when a stop has been asked
    /// already; otherwise once, by the first stop.
    pub fn wake_at_stop(&self, wake: impl Fn() + Send + Sync + 'static) {
        let mut wakers = lock(&self.wakers);
        // Read under the list's lock, which a stop takes after it sets the
        // flag: either the stop takes this waker, or the flag is seen here.
        if !self.stopping() {
            wakers.push(Box::new(wake));
            return;
        }
        drop(wakers);
        wake();
    }

    /// A listener whose blocking `accept` a stop must end. The accept loop
    /// checks [`Control::stopping`] as soon as `accept` returns.
    pub fn register_listener(&self, addr: SocketAddr) {
        lock(&self.listeners).push(addr);
    }

    /// Forget a listener that has stopped accepting on its own.
    pub fn forget_listener(&self, addr: SocketAddr) {
        lock(&self.listeners).retain(|a| *a != addr);
    }

    /// Wake one listener out of its `accept`, by connecting to it. A
    /// listener bound to the unspecified address is reached on loopback.
    pub fn wake_listener(addr: SocketAddr) {
        let mut to = addr;
        if to.ip().is_unspecified() {
            to.set_ip(match to {
                SocketAddr::V4(_) => std::net::Ipv4Addr::LOCALHOST.into(),
                SocketAddr::V6(_) => std::net::Ipv6Addr::LOCALHOST.into(),
            });
        }
        let _ = TcpStream::connect_timeout(&to, Duration::from_millis(250));
    }

    fn wake_listeners(&self) {
        let addrs: Vec<SocketAddr> = lock(&self.listeners).clone();
        for a in addrs {
            Control::wake_listener(a);
        }
    }

    /// The next connection id: one sequence for every listener and every
    /// in-process connection of this database, so an id names one session.
    pub fn next_connection_id(&self) -> u64 {
        self.next_connection.fetch_add(1, Ordering::Relaxed)
    }

    /// A connection's socket, kept so a stop can end a reader blocked in
    /// `read`. The clone shares the socket; it holds no thread.
    pub fn register_connection(&self, id: u64, socket: &TcpStream) {
        if let Ok(clone) = socket.try_clone() {
            lock(&self.conns).insert(
                id,
                Conn {
                    socket: clone,
                    listener: None,
                    closed: Arc::default(),
                },
            );
        }
    }

    /// Connection `id` was accepted by the listener bound to `listener`:
    /// the listener whose listing shows it and whose stop closes it. Said by
    /// the accept loop once the connection is registered, under the table's
    /// lock, so a connection that has ended meanwhile is not recorded again.
    ///
    /// By the listener's address, not its port: two listeners may share a
    /// port on different addresses, and one's stop must not close the
    /// other's clients.
    pub fn accepted_on(&self, id: u64, listener: SocketAddr) {
        if let Some(c) = lock(&self.conns).get_mut(&id) {
            c.listener = Some(listener);
        }
    }

    /// The connection ended: its socket is no longer the stop's to close.
    pub fn forget_connection(&self, id: u64) {
        lock(&self.conns).remove(&id);
    }

    /// The connections open now: each one's id and its peer's address.
    pub fn connections(&self) -> Vec<(u64, Option<SocketAddr>)> {
        lock(&self.conns)
            .iter()
            .map(|(id, c)| (*id, c.socket.peer_addr().ok()))
            .collect()
    }

    /// End one connection's reader: it hands its worker nothing more, its
    /// socket's read half is shut, and it tells its worker the session
    /// closed. Replies already produced still go out. `false` when no such
    /// connection is open.
    ///
    /// Nothing the client sends after this returns is run, and nothing it
    /// sent before that the reader had yet to look at for the last time
    /// ([`Registered::closed`]). What the reader had passed by then, one
    /// read's bytes at most still on their way, is treated as when a client
    /// goes: a statement running or waiting is stopped, and one that finishes
    /// first may have committed and been answered.
    pub fn close_connection(&self, id: u64) -> bool {
        match lock(&self.conns).get(&id) {
            Some(c) => {
                c.close(std::net::Shutdown::Read);
                true
            }
            None => false,
        }
    }

    /// End every connection's reader, as [`Control::close_connection`] does
    /// for one.
    pub fn close_connections(&self) {
        for c in lock(&self.conns).values() {
            c.close(std::net::Shutdown::Read);
        }
    }

    /// Shut BOTH halves of every connection's socket: its reader ends, and a
    /// writer blocked on a client that has stopped reading is refused its
    /// write instead of waiting out the write timeout.
    ///
    /// For a stop that has already waited for the replies that could be
    /// delivered. What is cut off here is a reply to a peer that was not
    /// taking it.
    pub fn close_connections_both(&self) {
        for c in lock(&self.conns).values() {
            c.close(std::net::Shutdown::Both);
        }
    }

    /// The connections accepted by the listener bound to `listener`
    /// ([`Control::accepted_on`]).
    pub fn connections_on(&self, listener: SocketAddr) -> Vec<(u64, Option<SocketAddr>)> {
        lock(&self.conns)
            .iter()
            .filter(|(_, c)| c.listener == Some(listener))
            .map(|(id, c)| (*id, c.socket.peer_addr().ok()))
            .collect()
    }

    /// End the reader of every connection accepted by the listener bound to
    /// `listener`: one listener's stop, which leaves the others' connections
    /// be, a listener's on the same port included.
    pub fn close_connections_on(&self, listener: SocketAddr) {
        for c in lock(&self.conns).values() {
            if c.listener == Some(listener) {
                c.close(std::net::Shutdown::Read);
            }
        }
    }

    /// How often a reader blocked on a quiet socket looks for a stop: the
    /// bound on how long an idle connection can hold a close up. Half a
    /// second by default.
    ///
    /// It is a poll because nothing else is portable: shutting the read half
    /// of a socket from another thread wakes a blocked `read` on Linux and
    /// does not on Windows, so a stop that relied on it would hang there.
    pub fn stop_poll(&self) -> Duration {
        Duration::from_millis(self.stop_poll_ms.load(Ordering::Relaxed).max(1))
    }

    /// Set [`Control::stop_poll`]. Connections accepted afterwards use it.
    pub fn set_stop_poll(&self, every: Duration) {
        self.stop_poll_ms.store(
            u64::try_from(every.as_millis()).unwrap_or(u64::MAX).max(1),
            Ordering::Relaxed,
        );
    }

    /// Hold each of the group-commit flusher's syncs back by `by` before it
    /// runs: a disk slower than the engine, whatever the host's own fsync
    /// costs. The flusher coalesces the hand-offs that queue while it syncs,
    /// and where a sync takes less time than a worker's statement nothing
    /// queues (ledger L-1771), so a test that the coalescing holds makes the
    /// sync the slower side. A test's alone; no server sets it.
    #[doc(hidden)]
    pub fn delay_group_commit_syncs(&self, by: Duration) {
        self.group_commit_sync_delay_us
            .store(u64::try_from(by.as_micros()).unwrap_or(u64::MAX), Ordering::Relaxed);
    }

    /// What [`Control::delay_group_commit_syncs`] asked for: zero unless a
    /// test asked.
    pub(crate) fn group_commit_sync_delay(&self) -> Duration {
        Duration::from_micros(self.group_commit_sync_delay_us.load(Ordering::Relaxed))
    }

    /// How many times a thread waiting on an in-process hand-off looks for
    /// its message before it parks: a caller waiting for its reply, and a
    /// worker that has just served an in-process session waiting for the
    /// next statement. `0` parks at once.
    ///
    /// A park and a wake cost tens of microseconds, which is more than a
    /// small statement; a caller in a loop pays it twice per statement.
    /// Spinning trades a bounded amount of one core for that. It is counted
    /// in looks, not time, because the engine reads no clock here.
    pub fn handoff_spin(&self) -> u32 {
        self.handoff_spin.load(Ordering::Relaxed)
    }

    /// Leave to spin for a hand-off, or `None` when as many threads are
    /// spinning already as may. A thread that is refused parks.
    ///
    /// A spin is worth its core only while there is a core to spare. A caller
    /// that spins is waiting for a worker to run, and with more callers than
    /// cores — sixty-four sessions on forty — every one of them spinning is
    /// forty cores looking for replies and none producing them; a worker
    /// that spins for its next turn holds a core the same way. So callers
    /// and workers take their permits from this one bound, and at most half
    /// the cores spin at once, whatever the number of either: under a few
    /// every one spins and pays no wake, and under many the rest park, which
    /// is what a thread with nothing to do should.
    pub fn spin_permit(&self) -> Option<SpinPermit<'_>> {
        if self.spinners.fetch_add(1, Ordering::Relaxed) >= self.spin_limit {
            self.spinners.fetch_sub(1, Ordering::Relaxed);
            return None;
        }
        Some(SpinPermit(self))
    }

    /// The most threads that may spin for a hand-off at once.
    pub fn spin_limit(&self) -> usize {
        self.spin_limit
    }

    /// Set [`Control::handoff_spin`].
    pub fn set_handoff_spin(&self, looks: u32) {
        // A spin waits for another thread to do something. With one core
        // that thread cannot run while this one spins, so every look is
        // time taken FROM the answer being waited for: the lever is off
        // there, whatever was asked.
        let cores = crate::available_cpus();
        let looks = if cores < 2 { 0 } else { looks };
        self.handoff_spin.store(looks, Ordering::Relaxed);
    }

    /// The names of the threads started and not yet joined.
    pub fn thread_names(&self) -> Vec<String> {
        lock(&self.threads).iter().map(|(n, _)| n.clone()).collect()
    }

    /// Join every thread that has ended, waiting up to `within` for the
    /// rest. Returns the names of those still running — empty when the stop
    /// is complete.
    ///
    /// A thread is never abandoned silently: a caller that gets names back
    /// knows something may still write, and must not release what a writer
    /// needs (the data directory's lock, above all).
    pub fn join(&self, within: Duration) -> Vec<String> {
        let deadline = Instant::now() + within;
        loop {
            {
                let mut threads = lock(&self.threads);
                let mut pending = Vec::new();
                for (name, h) in std::mem::take(&mut *threads) {
                    if h.is_finished() {
                        let _ = h.join();
                    } else {
                        pending.push((name, h));
                    }
                }
                *threads = pending;
                if threads.is_empty() {
                    return Vec::new();
                }
                if Instant::now() >= deadline {
                    return threads.iter().map(|(n, _)| n.clone()).collect();
                }
            }
            std::thread::sleep(Duration::from_millis(2));
        }
    }

    /// [`Control::join`] for the threads whose names start with `prefix`
    /// only — the engine workers, which a close waits on before it ends the
    /// connections they were answering.
    pub fn join_named(&self, prefix: &str, within: Duration) -> Vec<String> {
        let deadline = Instant::now() + within;
        loop {
            {
                let mut threads = lock(&self.threads);
                let mut kept = Vec::new();
                let mut waiting = Vec::new();
                for (name, h) in std::mem::take(&mut *threads) {
                    if !name.starts_with(prefix) {
                        kept.push((name, h));
                    } else if h.is_finished() {
                        let _ = h.join();
                    } else {
                        waiting.push(name.clone());
                        kept.push((name, h));
                    }
                }
                *threads = kept;
                if waiting.is_empty() || Instant::now() >= deadline {
                    return waiting;
                }
            }
            std::thread::sleep(Duration::from_millis(2));
        }
    }

    /// Set what a durability failure does. See [`FatalPolicy`].
    pub fn set_fatal_policy(&self, policy: FatalPolicy) {
        self.fatal.store(
            match policy {
                FatalPolicy::Abort => 0,
                FatalPolicy::Poison => 1,
            },
            Ordering::Release,
        );
    }

    /// What a durability failure does.
    pub fn fatal_policy(&self) -> FatalPolicy {
        match self.fatal.load(Ordering::Acquire) {
            0 => FatalPolicy::Abort,
            _ => FatalPolicy::Poison,
        }
    }

    /// A failure the store cannot recover from happened. Under
    /// [`FatalPolicy::Poison`] the database is marked, with the first reason
    /// kept, and the caller withholds what it was about to answer. Under
    /// [`FatalPolicy::Abort`] the process ends: through the stop
    /// [`Control::set_abort_by`] installed, when there is one — the database
    /// is marked as under `Poison`, so nothing more is answered, and the stop
    /// is asked for, which finishes what it can and releases the data
    /// directory's lock — and otherwise by `abort()`, here.
    pub fn fatal(&self, reason: &str) {
        match self.fatal_policy() {
            FatalPolicy::Abort => {
                let by = lock(&self.abort_by).clone();
                match by {
                    Some(stop) => {
                        if self.mark_poisoned(reason) {
                            engram_observe::log_error!(
                                "[engram-server] FATAL: {reason}; nothing more is answered, and the \
                                 process stops so a restart recovers the durable prefix"
                            );
                        }
                        stop(reason);
                    }
                    None => {
                        engram_observe::log_error!(
                            "[engram-server] FATAL: {reason}; aborting so a restart recovers the \
                                 durable prefix"
                        );
                        std::process::abort()
                    }
                }
            }
            FatalPolicy::Poison => self.poison(reason),
        }
    }

    /// End the process through `stop` under [`FatalPolicy::Abort`], rather
    /// than by `abort()`: the server binary's stop
    /// ([`crate::process::serve_until_stopped`]), which finishes the
    /// database — every thread joined — and releases its data directory's
    /// lock before the process exits. `abort()` runs no destructor and
    /// publishes no audit beacon, so it left the lock behind for the next
    /// start to refuse. `stop` is called on the thread that met the failure,
    /// after the database has stopped answering, and must return: it asks
    /// for the stop, which runs on another thread.
    pub fn set_abort_by(&self, stop: impl Fn(&str) + Send + Sync + 'static) {
        *lock(&self.abort_by) = Some(Arc::new(stop));
    }

    /// Poison the database, whatever its policy: nothing more is answered
    /// until it is closed and opened again. The first reason is kept.
    ///
    /// What [`Control::fatal`] does under [`FatalPolicy::Poison`] — and what
    /// a program does itself when it knows the storage under a database is
    /// gone (a volume detached, a disk failing its health checks) and wants
    /// every session refused NOW, rather than at the first write that finds
    /// out.
    pub fn poison(&self, reason: &str) {
        if self.mark_poisoned(reason) {
            engram_observe::log_error!(
                "[engram-server] FATAL: {reason}; this database is POISONED — nothing more \
                     is answered until it is closed and opened again"
            );
        }
    }

    /// Mark the database poisoned for `reason`: `true` when it is the first
    /// reason, which is the one kept. The first also runs the storage
    /// owner's latch ([`Control::set_on_poison`]), whichever way the
    /// database came to be poisoned: [`Control::poison`], or
    /// [`Control::fatal`] under [`FatalPolicy::Abort`] with a stop of its
    /// own, whose stop must not sync the log the failure left behind.
    fn mark_poisoned(&self, reason: &str) -> bool {
        let first = {
            let mut r = lock(&self.poison_reason);
            let first = r.is_none();
            if first {
                *r = Some(reason.to_string());
            }
            first
        };
        self.poisoned.store(true, Ordering::Release);
        if first {
            // Whoever owns the storage latches it, once and outside the
            // reason's lock: a poisoned database whose log still took a
            // sync could vouch, on a second try the disk accepts, for pages
            // the kernel dropped on the first.
            if let Some(f) = lock(&self.on_poison).as_ref() {
                f(reason);
            }
        }
        first
    }

    /// What runs, once, when the database is poisoned: the owner of the
    /// storage fails its write-ahead log, so that nothing is synced or
    /// acknowledged afterwards by ANY path, not only the ones that ask
    /// whether the database is poisoned first.
    pub fn set_on_poison(&self, f: impl Fn(&str) + Send + Sync + 'static) {
        *lock(&self.on_poison) = Some(Box::new(f));
    }

    /// Whether a durability failure has poisoned this database: one relaxed
    /// load, which is all a statement's admission costs.
    pub fn poisoned(&self) -> bool {
        self.poisoned.load(Ordering::Relaxed)
    }

    /// Why the database is poisoned, when it is.
    pub fn poison_reason(&self) -> Option<String> {
        lock(&self.poison_reason).clone()
    }

    /// What this database's TLS certificates have done since its boot.
    pub fn tls_reloads(&self) -> TlsReloads {
        *lock(&self.tls_reloads)
    }

    /// Wait until `done` holds of what this database's TLS certificates have
    /// done, or `within` has passed. Returns what they had done by then,
    /// which `done` holds of unless the wait ran out.
    ///
    /// A replacement written to a certificate's files is read at the
    /// reloader's next check. Whoever wrote one waits here for that check's
    /// outcome, and for this database's alone: the process-wide counters
    /// also move for every other database the process runs, so a wait on
    /// them can end on another database's reload.
    ///
    /// `done` is asked with no lock held, so it may read this control —
    /// [`Control::tls_reloads`] included — and however long it takes, it
    /// holds no reloader up.
    pub fn wait_for_tls_reload(&self, within: Duration, done: impl Fn(TlsReloads) -> bool) -> TlsReloads {
        let deadline = Instant::now() + within;
        let mut seen = self.tls_reloads();
        loop {
            if done(seen) || Instant::now() >= deadline {
                return seen;
            }
            let mut now = lock(&self.tls_reloads);
            // Waited on only while the counts are what `done` was asked of:
            // a reload counted while it was being asked woke nobody, and is
            // asked of at once.
            if *now == seen {
                let left = deadline.saturating_duration_since(Instant::now());
                now = self
                    .tls_reloaded
                    .wait_timeout(now, left)
                    .unwrap_or_else(|e| e.into_inner())
                    .0;
            }
            seen = *now;
        }
    }

    /// Count one certificate reload of this database, `loaded` or refused,
    /// and wake every [`Control::wait_for_tls_reload`].
    pub(crate) fn tls_reload_done(&self, loaded: bool) {
        {
            let mut seen = lock(&self.tls_reloads);
            if loaded {
                seen.loaded += 1;
            } else {
                seen.refused += 1;
            }
        }
        self.tls_reloaded.notify_all();
    }
}

/// A connection in the control's table: its socket, and the address of the
/// listener that accepted it, once the accept loop has said
/// ([`Control::accepted_on`]).
struct Conn {
    socket: TcpStream,
    listener: Option<SocketAddr>,
    /// Shared with the connection's reader ([`Registered::closed`]).
    closed: Arc<AtomicBool>,
}

impl Conn {
    /// Tell the reader, and then shut `half` of the socket: a read that
    /// comes back after the shut finds the connection closed, whatever it
    /// read. Shutting the read half alone does not keep back what had
    /// arrived: a system may hand that out before the end of the stream.
    fn close(&self, half: std::net::Shutdown) {
        self.closed.store(true, Ordering::Release);
        let _ = self.socket.shutdown(half);
    }
}

/// Leave to spin ([`Control::spin_permit`]), given back when this drops.
#[derive(Debug)]
pub struct SpinPermit<'c>(&'c Control);

impl Drop for SpinPermit<'_> {
    fn drop(&mut self) {
        self.0.spinners.fetch_sub(1, Ordering::Relaxed);
    }
}

/// A connection's place in the control's table, given up when this drops —
/// so a reader that ends by any path, an unwind included, leaves no socket
/// behind for a stop to close.
pub struct Registered {
    ctl: Arc<Control>,
    id: u64,
    closed: Arc<AtomicBool>,
}

impl Registered {
    /// Take over the registration [`Control::register_connection`] made for
    /// `id`.
    pub fn new(ctl: &Arc<Control>, id: u64) -> Registered {
        let closed = lock(&ctl.conns).get(&id).map(|c| Arc::clone(&c.closed));
        Registered {
            ctl: Arc::clone(ctl),
            id,
            closed: closed.unwrap_or_default(),
        }
    }

    /// Whether the server has closed the connection
    /// ([`Control::close_connection`] and the closes beside it). Its reader
    /// asks last before it hands on what it read, after every wait, and then
    /// hands on nothing: one load for each read.
    ///
    /// No lock joins the look to the handing over. Bytes looked at before the
    /// close and handed on after it are as bytes handed on just before it,
    /// which a worker may have yet to begin; bytes read after it are never
    /// handed on, since it is said before the socket is shut.
    pub fn closed(&self) -> bool {
        self.closed.load(Ordering::Acquire)
    }

    /// Whether the connection's database has been asked to stop.
    pub fn stopping(&self) -> bool {
        self.ctl.stopping()
    }

    /// See [`Control::stop_poll`].
    pub fn stop_poll(&self) -> Duration {
        self.ctl.stop_poll()
    }
}

/// What one [`PolledRead::read`] came back with.
#[derive(Debug)]
pub enum Polled {
    /// This many bytes were read.
    Data(usize),
    /// The peer closed the connection, or the read failed.
    Closed,
    /// The timeout the socket was armed with — the idle timeout, or a login
    /// deadline — ran out. The error is the one the read itself would have
    /// returned had nothing been polling.
    TimedOut(std::io::Error),
    /// The database was asked to stop.
    Stopped,
}

/// A connection reader's blocking read, interrupted often enough to notice
/// a stop — and at no cost per message.
///
/// The socket is armed ONCE with the smaller of the timeout its owner wanted
/// and the stop poll; the timeout the owner wanted is then kept here, in
/// user space, measured from the last byte read — or from the last poll at
/// which its owner said the connection was busy ([`PolledRead::read_held`]).
/// A read that returns data touches the clock and nothing else: no
/// `setsockopt` per message, which on a path that answers in a hundred
/// microseconds would have been the largest thing on it.
pub struct PolledRead {
    armed: bool,
    want: Option<Duration>,
    since: Instant,
    /// Whether the last poll found the connection held: the first that
    /// finds it let go starts its idle time ([`PolledRead::read_held`]).
    held: bool,
}

impl Default for PolledRead {
    fn default() -> Self {
        PolledRead {
            armed: false,
            want: None,
            since: Instant::now(),
            held: false,
        }
    }
}

impl PolledRead {
    /// A read not yet armed: the first [`PolledRead::read`] takes the
    /// socket's current timeout as the one its owner wants.
    pub fn new() -> PolledRead {
        PolledRead::default()
    }

    /// The socket's timeout was set by its owner again (a login deadline
    /// being re-armed, the idle timeout taking over from it): take the new
    /// one at the next read.
    pub fn rearm(&mut self) {
        self.armed = false;
    }

    /// Read into `buf`, returning as soon as there is data, the peer has
    /// gone, the owner's timeout has run out, or a stop is asked.
    pub fn read(&mut self, s: &mut TcpStream, buf: &mut [u8], on: &Registered) -> Polled {
        self.read_held(s, buf, on, &|| false)
    }

    /// [`PolledRead::read`], where the connection is not idle while `held`
    /// says so — a statement of its own running, or what it sent waiting
    /// for a worker (batch 3p, D5): no poll that finds it held times it
    /// out, and the first poll that finds it let go starts its idle time
    /// afresh, so the connection is reaped only once nothing of it has run
    /// or waited for the whole of the owner's timeout. Counted from the
    /// last poll that found it held, the time left was the timeout less
    /// the time since that poll: below the stop poll the socket polls every
    /// timeout, and the first poll after a statement's end reaped a
    /// connection quiet for next to nothing (batch 3p, D5's re-review). The
    /// timeout the owner armed the socket with is kept as it was.
    pub fn read_held(&mut self, s: &mut TcpStream, buf: &mut [u8], on: &Registered, held: &dyn Fn() -> bool) -> Polled {
        use std::io::Read;
        if !self.armed {
            self.want = s.read_timeout().ok().flatten();
            let poll = on.stop_poll();
            let _ = s.set_read_timeout(Some(self.want.map_or(poll, |w| w.min(poll))));
            self.armed = true;
            self.since = Instant::now();
        }
        self.read_held_by(&mut |b| s.read(b), buf, on, held)
    }

    /// [`PolledRead::read_held`]'s loop over `read`, the armed socket's read.
    fn read_held_by(
        &mut self,
        read: &mut dyn FnMut(&mut [u8]) -> std::io::Result<usize>,
        buf: &mut [u8],
        on: &Registered,
        held: &dyn Fn() -> bool,
    ) -> Polled {
        loop {
            match read(buf) {
                Ok(0) => return Polled::Closed,
                Ok(n) => {
                    self.since = Instant::now();
                    self.held = false;
                    return Polled::Data(n);
                }
                // A WAIT A SIGNAL CUT SHORT IS NOT A CONNECTION THAT CLOSED
                // (ledger L-2241). A socket with a receive timeout answers
                // `EINTR` to a read that a signal interrupts, and to one
                // that was waiting when its process was stopped and
                // continued (signal(7): no handler is needed, and such a
                // read is never restarted). Every reader waits in such a
                // read, and this was taken for the peer's going: a server
                // stopped and continued (a debugger's stop, `SIGSTOP` and
                // `SIGCONT`) closed every connection it had and stopped
                // every statement running on them. The wait is taken up
                // again; its timeout is kept by the clock here, so nothing
                // of it is lost to the interruption.
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {
                    engram_observe::counted!("server.a read a signal interrupted was read again");
                    if on.stopping() {
                        return Polled::Stopped;
                    }
                }
                Err(e)
                    if matches!(
                        e.kind(),
                        std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
                    ) =>
                {
                    if on.stopping() {
                        return Polled::Stopped;
                    }
                    let out = self.want.is_some_and(|w| self.since.elapsed() >= w);
                    if self.want.is_some() && held() {
                        if out {
                            engram_observe::counted!("server.idle read timeout held for a statement running");
                        }
                        self.since = Instant::now();
                        self.held = true;
                        continue;
                    }
                    // Let go since the last poll: its idle time starts now,
                    // and a whole timeout of it is the connection's.
                    if std::mem::replace(&mut self.held, false) {
                        self.since = Instant::now();
                        continue;
                    }
                    if out {
                        return Polled::TimedOut(e);
                    }
                }
                Err(_) => return Polled::Closed,
            }
        }
    }
}

impl Drop for Registered {
    fn drop(&mut self) {
        self.ctl.forget_connection(self.id);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_wait_ends_as_soon_as_a_stop_is_asked() {
        let ctl = Control::new();
        let c = Arc::clone(&ctl);
        let (tx, rx) = std::sync::mpsc::channel();
        ctl.spawn("waiter", move || {
            let stopped = c.wait(Duration::from_secs(600));
            let _ = tx.send(stopped);
        })
        .expect("spawn");
        ctl.stop();
        assert!(
            rx.recv_timeout(Duration::from_secs(5))
                .expect("the waiter returned"),
            "a wait that a stop interrupts says so"
        );
        assert!(
            ctl.join(Duration::from_secs(5)).is_empty(),
            "and its thread is joined"
        );
    }

    #[test]
    fn a_wait_that_runs_its_course_does_not_claim_a_stop() {
        let ctl = Control::new();
        assert!(!ctl.wait(Duration::from_millis(5)));
    }

    /// A thread waiting on a condition of its own, for far longer than any
    /// test waits, ends as soon as a stop is asked, once it has had the stop
    /// wake it (ledger L-1672); and one that asks after the stop is woken at
    /// once. The stop is asked only once the thread is in its wait: a thread
    /// that had not reached it yet would see the flag at its first look and
    /// end, woken or not, and prove nothing of the waker.
    #[test]
    fn a_stop_wakes_a_thread_waiting_on_a_condition_of_its_own() {
        let ctl = Control::new();
        let waiting = Arc::new((Mutex::new(()), Condvar::new()));
        let woken = Arc::clone(&waiting);
        ctl.wake_at_stop(move || {
            let _held = lock(&woken.0);
            woken.1.notify_all();
        });
        let (c, w) = (Arc::clone(&ctl), Arc::clone(&waiting));
        let (at_wait, reached) = std::sync::mpsc::channel();
        ctl.spawn("own-condition", move || {
            let mut held = lock(&w.0);
            while !c.stopping() {
                // Said under the lock the wait gives up: the thread has
                // looked at the flag, and holds the lock until it waits.
                let _ = at_wait.send(());
                held = w.1.wait_timeout(held, Duration::from_secs(600)).unwrap_or_else(|e| e.into_inner()).0;
            }
        })
        .expect("spawn");
        reached.recv_timeout(Duration::from_secs(5)).expect("the thread did not reach its wait");
        // Taken only once the thread's wait has let it go: it is waiting.
        drop(lock(&waiting.0));
        ctl.stop();
        assert!(
            ctl.join(Duration::from_secs(5)).is_empty(),
            "a thread waiting on a condition of its own did not see the stop"
        );
        let (tx, rx) = std::sync::mpsc::channel();
        ctl.wake_at_stop(move || {
            let _ = tx.send(());
        });
        assert!(rx.try_recv().is_ok(), "a waker asked for after the stop was not called at once");
    }

    /// The lines a log sink was handed.
    #[derive(Default)]
    struct Kept(Mutex<Vec<String>>);

    impl engram_observe::log::LogSink for Kept {
        fn log(&self, _: engram_observe::log::Level, line: &str) {
            lock(&self.0).push(line.to_string());
        }
    }

    /// A thread the database cannot run without that panics ends for the
    /// life of the process. It used to end in silence: nothing went through
    /// the log sink, no counter moved and the health check still said `ok`,
    /// so a maintenance or stats thread a forgotten key view ended was found
    /// only by what stopped happening. Now its end is logged naming it, it
    /// is counted, and the health check names it until the database is
    /// started again.
    #[test]
    fn a_background_thread_that_panics_is_reported_by_name() {
        let kept = Arc::new(Kept::default());
        let swapped = lock(&crate::LOG_SINK_SWAPPED);
        let before = engram_observe::log::set_sink(Some(Arc::clone(&kept) as Arc<dyn engram_observe::log::LogSink>));
        let ctl = Control::new();
        ctl.must_spawn("a-background-thread", None, || panic!("the test made this thread panic"));
        let joined = ctl.join(Duration::from_secs(5));
        engram_observe::log::set_sink(before);
        drop(swapped);
        assert!(joined.is_empty(), "the thread did not end: {joined:?}");
        let lines = lock(&kept.0).clone();
        assert!(
            lines
                .iter()
                .any(|l| l.contains("`a-background-thread`") && l.contains("the test made this thread panic")),
            "the thread's end was not logged naming it and why: {lines:?}"
        );
        let (status, body) = crate::metrics::health(&engram_store::Store::new(), &ctl);
        assert!(
            status.starts_with("503") && body.contains("a-background-thread"),
            "the health check does not name the thread that ended: {status} {body}"
        );
        let exposed = crate::metrics::render(None);
        assert!(
            exposed
                .lines()
                .any(|l| l.starts_with("engram_server_threads_ended_by_a_panic_total ") && !l.ends_with(" 0")),
            "no metric counts the thread that ended"
        );
    }

    #[test]
    fn a_thread_still_running_is_named_not_abandoned() {
        let ctl = Control::new();
        let (tx, rx) = std::sync::mpsc::channel::<()>();
        ctl.spawn("stuck", move || {
            let _ = rx.recv();
        })
        .expect("spawn");
        assert_eq!(
            ctl.join(Duration::from_millis(50)),
            vec!["stuck".to_string()]
        );
        drop(tx);
        assert!(ctl.join(Duration::from_secs(5)).is_empty());
    }

    #[test]
    fn poison_keeps_the_first_reason_and_does_not_end_the_process() {
        let ctl = Control::new();
        ctl.set_fatal_policy(FatalPolicy::Poison);
        assert!(!ctl.poisoned());
        ctl.fatal("the first failure");
        ctl.fatal("a later one");
        assert!(ctl.poisoned());
        assert_eq!(ctl.poison_reason().as_deref(), Some("the first failure"));
    }

    /// The binary's path: `Abort` with a stop of its own. The storage owner's
    /// latch runs there too, once, with the first reason, before the stop is
    /// asked: that stop syncs the log as it finishes the database, and a log
    /// left unlatched after a failed sync could vouch on a second sync for
    /// pages the kernel dropped on the first. Every failure still asks the stop.
    #[test]
    fn an_abort_by_a_stop_of_its_own_latches_the_storage_once_before_it_stops() {
        let ctl = Control::new();
        ctl.set_fatal_policy(FatalPolicy::Abort);
        let stops = Arc::new(AtomicU64::new(0));
        let latched: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
        {
            let (stops, latched) = (Arc::clone(&stops), Arc::clone(&latched));
            ctl.set_abort_by(move |_why: &str| {
                assert!(!lock(&latched).is_empty(), "the stop was asked before the storage was latched");
                stops.fetch_add(1, Ordering::SeqCst);
            });
        }
        {
            let latched = Arc::clone(&latched);
            ctl.set_on_poison(move |why: &str| lock(&latched).push(why.to_string()));
        }
        ctl.fatal("first");
        ctl.fatal("second");
        assert_eq!(*lock(&latched), vec!["first".to_string()], "the storage owner's latch, once, with the first reason");
        assert_eq!(stops.load(Ordering::SeqCst), 2, "each failure asks the stop");
        assert!(ctl.poisoned(), "and the database answers nothing more");
        assert_eq!(ctl.poison_reason().as_deref(), Some("first"));
    }

    #[test]
    fn no_more_threads_spin_at_once_than_half_the_cores() {
        // What guards this: with more callers than cores, every caller
        // spinning for its reply leaves no core for the worker that would
        // send it. The bound is on how many spin AT ONCE, and a permit given
        // back is a permit another thread may take.
        let ctl = Control::new();
        let limit = ctl.spin_limit();
        assert!(limit >= 1, "one thread may always spin");
        let held: Vec<_> = (0..limit).map(|_| ctl.spin_permit()).collect();
        assert!(held.iter().all(Option::is_some), "the first {limit} are let spin");
        assert!(ctl.spin_permit().is_none(), "and the one past the limit parks");
        assert!(ctl.spin_permit().is_none(), "a refusal takes no permit with it");
        drop(held);
        assert!(ctl.spin_permit().is_some(), "a permit given back is taken again");
    }

    #[test]
    fn a_reload_wait_whose_question_reads_the_control_ends_at_the_reload() {
        let ctl = Control::new();
        let (c, asking) = (Arc::clone(&ctl), Arc::clone(&ctl));
        let (asked_tx, asked) = std::sync::mpsc::channel();
        let (tx, rx) = std::sync::mpsc::channel();
        ctl.spawn("reload-waiter", move || {
            let seen = c.wait_for_tls_reload(Duration::from_secs(600), |_| {
                let now = asking.tls_reloads();
                let _ = asked_tx.send(());
                now.loaded >= 1
            });
            let _ = tx.send(seen);
        })
        .expect("spawn");
        asked
            .recv_timeout(Duration::from_secs(5))
            .expect("a wait whose question reads the control's counts is asked it");
        ctl.tls_reload_done(true);
        let seen = rx.recv_timeout(Duration::from_secs(5)).expect("the wait ended at the reload");
        assert_eq!(seen, TlsReloads { loaded: 1, refused: 0 });
        assert!(ctl.join(Duration::from_secs(5)).is_empty());
    }

    #[test]
    fn a_slow_reload_question_holds_no_reload_up() {
        let ctl = Control::new();
        let c = Arc::clone(&ctl);
        let (asked_tx, asked) = std::sync::mpsc::channel();
        let (go_tx, go) = std::sync::mpsc::channel::<()>();
        let (tx, rx) = std::sync::mpsc::channel();
        ctl.spawn("reload-waiter", move || {
            let seen = c.wait_for_tls_reload(Duration::from_secs(600), |seen| {
                if seen.loaded == 0 {
                    // The first asking takes as long as the test says.
                    let _ = asked_tx.send(());
                    let _ = go.recv_timeout(Duration::from_secs(30));
                }
                seen.loaded >= 1
            });
            let _ = tx.send(seen);
        })
        .expect("spawn");
        asked.recv_timeout(Duration::from_secs(5)).expect("the wait is asked");
        // While the question is still being answered, the reloader counts
        // its reload and goes on.
        let (r, (done_tx, done)) = (Arc::clone(&ctl), std::sync::mpsc::channel());
        ctl.spawn("reloader", move || {
            r.tls_reload_done(true);
            let _ = done_tx.send(());
        })
        .expect("spawn");
        let counted = done.recv_timeout(Duration::from_secs(5));
        let _ = go_tx.send(());
        counted.expect("the reloader counted its reload while a waiter's question was being answered");
        let seen = rx.recv_timeout(Duration::from_secs(5)).expect("the wait ended at the reload");
        assert_eq!(seen.loaded, 1);
        assert!(ctl.join(Duration::from_secs(5)).is_empty());
    }

    /// Every way a server closes connections tells their readers, and no
    /// other connection's: one by its id, a listener's, and all of them. The
    /// socket is a TLS session's, registered as three connections.
    #[test]
    fn every_close_tells_the_readers_of_the_connections_it_closes() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
        let addr = listener.local_addr().expect("addr");
        let accepting = std::thread::spawn(move || {
            let (socket, _) = listener.accept().expect("accept");
            engram_test_tls::pki().accept(socket).expect("the server's side of the handshake")
        });
        let _client = engram_test_tls::stream(addr).expect("connect");
        let session = accepting.join().expect("the handshake");
        let elsewhere: SocketAddr = "127.0.0.2:7687".parse().expect("an address");
        type Close = fn(&Control, SocketAddr);
        let closes: [(&str, Close, [bool; 3]); 4] = [
            ("by its id", |c, _| assert!(c.close_connection(3)), [false, false, true]),
            ("a listener's", |c, on| c.close_connections_on(on), [true, false, false]),
            ("all, to read", |c, _| c.close_connections(), [true; 3]),
            ("all, both ways", |c, _| c.close_connections_both(), [true; 3]),
        ];
        for (which, close, expected) in closes {
            let ctl = Control::new();
            let readers = [1, 2, 3].map(|id| {
                ctl.register_connection(id, session.get_ref());
                Registered::new(&ctl, id)
            });
            ctl.accepted_on(1, addr);
            ctl.accepted_on(2, elsewhere);
            assert_eq!(readers.each_ref().map(Registered::closed), [false; 3], "{which}: closed before the close");
            close(&ctl, addr);
            assert_eq!(readers.each_ref().map(Registered::closed), expected, "{which}: the readers told");
        }
    }

    #[test]
    fn a_stop_wakes_a_listener_blocked_in_accept() {
        let ctl = Control::new();
        let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
        let addr = listener.local_addr().expect("addr");
        ctl.register_listener(addr);
        let c = Arc::clone(&ctl);
        ctl.spawn("accept", move || {
            for _ in listener.incoming() {
                if c.stopping() {
                    break;
                }
            }
        })
        .expect("spawn");
        ctl.stop();
        assert!(
            ctl.join(Duration::from_secs(5)).is_empty(),
            "the accept loop ended"
        );
        assert!(
            engram_test_tls::nothing_listens_at(addr, Duration::from_millis(500)),
            "and its port is released"
        );
    }

    /// A CONNECTION HELD BUSY IS GIVEN ITS WHOLE IDLE TIMEOUT ONCE NOTHING OF
    /// IT RUNS OR WAITS (batch 3p, D5's re-review). The read counted the idle
    /// time again from each poll that found the connection held, so once its
    /// statement ended the client had the idle timeout less the time since
    /// the last such poll. Below the stop poll the socket polls every idle
    /// timeout, so the first poll after the statement's end found a full
    /// timeout gone and reaped a connection quiet for next to nothing. Here
    /// the idle timeout is 300 ms, below the poll's 500 ms, and the
    /// connection is held for more than one timeout: once it is let go, it
    /// is reaped no sooner than 300 ms later. The connection is a TLS
    /// session's, whose socket a TLS connection's reader reads as this one
    /// does.
    #[test]
    fn a_connection_held_busy_is_given_its_whole_idle_timeout_once_nothing_of_it_runs() {
        let ctl = Control::new();
        let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
        let addr = listener.local_addr().expect("addr");
        let accepting = std::thread::spawn(move || {
            let (socket, _) = listener.accept().expect("accept");
            engram_test_tls::pki().accept(socket).expect("the server's side of the handshake")
        });
        let client = engram_test_tls::stream(addr).expect("connect");
        let session = accepting.join().expect("the handshake");
        let mut server = session.get_ref().try_clone().expect("the session's socket");
        let idle = Duration::from_millis(300);
        assert!(idle < ctl.stop_poll(), "the premise: the idle timeout is below the stop poll");
        server.set_read_timeout(Some(idle)).expect("timeout");
        let on = Registered::new(&ctl, 1);
        let held = Arc::new(std::sync::atomic::AtomicBool::new(true));
        let let_go = Arc::new(Mutex::new(None::<Instant>));
        let (h, l) = (Arc::clone(&held), Arc::clone(&let_go));
        let reader = std::thread::spawn(move || {
            let mut buf = [0u8; 16];
            let mut polled = PolledRead::new();
            let polled = polled.read_held(&mut server, &mut buf, &on, &|| h.load(Ordering::SeqCst));
            let reaped = Instant::now();
            let since = l.lock().expect("let go").expect("let go before it was reaped");
            (matches!(polled, Polled::TimedOut(_)), reaped.duration_since(since))
        });
        // Held across three idle timeouts, then let go between two polls.
        std::thread::sleep(idle * 3 + idle / 2);
        *let_go.lock().expect("let go") = Some(Instant::now());
        held.store(false, Ordering::SeqCst);
        let (timed_out, quiet) = reader.join().expect("the reader");
        drop((client, session));
        assert!(timed_out, "the read did not time out once the connection was let go");
        assert!(
            quiet >= idle,
            "a connection quiet for {quiet:?} once nothing of it ran was reaped, under its idle timeout of {idle:?}"
        );
    }

    /// A READ A SIGNAL INTERRUPTED IS READ AGAIN (ledger L-2241). A socket
    /// with a receive timeout answers `EINTR` to a read a signal cuts short,
    /// and to one waiting when its process is stopped and continued; the
    /// reader took any error but its timeout for the peer's going, and
    /// closed the connection. Here the read is the reader's own loop over
    /// answers given in turn: interrupted twice, then data. Any other error
    /// is still the connection's end, and an interrupted read under a stop
    /// is the stop.
    #[test]
    fn a_read_a_signal_interrupted_is_read_again() {
        let interrupted = || Err(std::io::Error::from(std::io::ErrorKind::Interrupted));
        let ctl = Control::new();
        let on = Registered::new(&ctl, 1);
        let mut buf = [0u8; 16];

        let mut polled = PolledRead::new();
        let mut answers = vec![interrupted(), interrupted(), Ok(5usize)].into_iter();
        let (got, counters) = engram_observe::with_counters(|| {
            polled.read_held_by(&mut |_| answers.next().expect("read once more"), &mut buf, &on, &|| true)
        });
        assert!(matches!(got, Polled::Data(5)), "an interrupted read was not read again");
        assert_eq!(
            counters.get("server.a read a signal interrupted was read again").copied(),
            Some(2),
            "{counters:?}"
        );

        let mut reset = |_: &mut [u8]| Err(std::io::Error::from(std::io::ErrorKind::ConnectionReset));
        assert!(
            matches!(polled.read_held_by(&mut reset, &mut buf, &on, &|| true), Polled::Closed),
            "a read that failed is its connection's end"
        );

        ctl.stop();
        let mut once = vec![interrupted()].into_iter();
        let got = polled.read_held_by(&mut |_| once.next().expect("read once"), &mut buf, &on, &|| true);
        assert!(matches!(got, Polled::Stopped), "an interrupted read under a stop is the stop");
    }
}
