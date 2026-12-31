//! Results of `mutate` that stay over a restart: what `keep: true` asks for.
//!
//! A kept result is a file beside the graph's segments, written by the
//! retrieval sidecars' writer (`crate::retrieval_sidecar`): each record sealed
//! under the graph's namespace key and bound to realm, namespace, name, place
//! and build, where the store seals, and in the clear where it does not. Its
//! first record says the key, the algorithm, who asked and what the values
//! were computed from; the others hold ids and values, a mebibyte each.
//!
//! WHAT A FILE MAY NEVER DO IS OUTLIVE WHAT IT WAS COMPUTED FROM. It is written
//! under a temporary name with no lock held; then, under the lock of the
//! graph's results, the graph is asked whether a property the result may be
//! computed from has been encrypted, or the graph dropped, since its statement
//! began, and only then is the file given its name. Whoever encrypts, drops or
//! shreds takes the same lock, notes it, and deletes; so a file is either not
//! yet named and refused, or named and deleted. A crash between the two is met
//! at the start and at the first use of any result, where every file's first
//! record is held against the properties encrypted now.
//!
//! WHOSE IT IS: the graph's, as a result in memory is, and served by what it
//! was computed from. A session not served one hears of it nowhere, whether it
//! is in memory or lies on disk alone: that is why a file's first record is
//! read before anything is said of any key.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::{Arc, RwLockWriteGuard};

use engram_cypher::Value;
use engram_observe::counted;
use engram_store::{AtRestError, StoreError};

use super::cache::ResultCache;
use super::modes::{AlgoConfig, AlgoResult, AlgoValues, ComputedFrom};
use super::pairs::Pairs;
use super::proc::CallError;
use crate::cancel::check;
use crate::interp::statement_gen;
use crate::retrieval_sidecar::{Identity, In, Kind, Out, Reader, Unloaded, Writer, kept_prefix};
use crate::stmt_memory::Charge;
use crate::{Graph, GraphError};

/// How many results one identity may keep of a graph.
pub(super) const KEPT_FOR_ONE: usize = 64;

/// The `as_of` of a result computed before this graph was opened: its commits
/// were counted by another run, and the number would say nothing now.
pub(super) const EARLIER: u64 = u64::MAX;

/// The form of a kept result's first record.
const FORM: u8 = 1;

/// The bytes of values one record holds at most.
const RECORD: usize = 1 << 20;

/// The most a write or a read holds beside the result: a record as it is
/// encoded, as it is sealed, and the file's buffer.
const BUFFERS: u64 = 4 * RECORD as u64;

impl AlgoResult {
    /// What its rows say of when it was computed: null where that was before
    /// this graph was opened.
    pub(super) fn as_of_value(&self) -> Value {
        as_of_value(self.as_of)
    }
}

/// [`AlgoResult::as_of_value`] of `as_of`.
pub(super) fn as_of_value(as_of: u64) -> Value {
    if as_of == EARLIER { Value::Null } else { Value::Int(as_of as i64) }
}

/// What the first record of a file says: all that is known of a result
/// without reading a value of it.
#[derive(Debug, Clone, PartialEq)]
pub(crate) struct Header {
    pub(super) key: String,
    pub(super) algorithm: String,
    /// Who asked for it, as [`asking`] says it.
    owner: [u8; 16],
    pub(super) from: ComputedFrom,
    iterations: u32,
    graphalytics: bool,
    converged: bool,
    outside: u64,
    relationships: u64,
    pub(super) nodes: u64,
    /// Which [`AlgoValues`].
    kind: u8,
    values: u64,
    /// Of pairs: where each node's start, how many nodes were compared and
    /// left out, and whether every pair was looked at.
    starts: u64,
    compared: u64,
    left_out: u64,
    exact: bool,
}

impl Header {
    fn of(key: &str, r: &AlgoResult) -> Header {
        let kind = match &r.values {
            AlgoValues::Float(_) => 0,
            AlgoValues::Id(_) => 1,
            AlgoValues::Count(_) => 2,
            AlgoValues::Distance(_) => 3,
            AlgoValues::Depth(_) => 4,
            AlgoValues::Pairs(_) => 5,
        };
        let (starts, compared, left_out, exact) = match &r.values {
            AlgoValues::Pairs(p) => (p.starts.len() as u64, p.compared, p.left_out, p.exact),
            _ => (0, 0, 0, false),
        };
        Header {
            key: key.to_string(),
            algorithm: r.algorithm.clone(),
            owner: asking(),
            from: r.computed_from.clone(),
            iterations: r.iterations,
            graphalytics: r.graphalytics,
            converged: r.converged,
            outside: r.outside,
            relationships: r.relationships,
            nodes: r.ids.len() as u64,
            kind,
            values: r.values.len() as u64,
            starts,
            compared,
            left_out,
            exact,
        }
    }

    fn encode(&self) -> Vec<u8> {
        let mut o = Out::default();
        o.u8(FORM);
        o.bytes(self.key.as_bytes());
        o.bytes(self.algorithm.as_bytes());
        o.bytes(&self.owner);
        let (tag, names): (u8, Vec<&String>) = match &self.from {
            ComputedFrom::Properties(ps) => (0, ps.iter().collect()),
            ComputedFrom::RowsReadingAllBut(unread) => (1, unread.iter().collect()),
        };
        o.u8(tag);
        o.u32(names.len() as u32);
        for name in names {
            o.bytes(name.as_bytes());
        }
        o.u32(self.iterations);
        for flag in [self.graphalytics, self.converged, self.exact] {
            o.u8(u8::from(flag));
        }
        o.u8(self.kind);
        for n in [
            self.outside,
            self.relationships,
            self.nodes,
            self.values,
            self.starts,
            self.compared,
            self.left_out,
        ] {
            o.u64(n);
        }
        o.0
    }

    /// The header a first record holds, or `None` where it is no such record.
    fn decode(record: &[u8]) -> Option<Header> {
        fn text(r: &mut In<'_>) -> Option<String> {
            std::str::from_utf8(r.bytes()?).ok().map(str::to_string)
        }
        let r = &mut In(record);
        if r.u8()? != FORM {
            return None;
        }
        let (key, algorithm) = (text(r)?, text(r)?);
        let owner: [u8; 16] = r.bytes()?.try_into().ok()?;
        let tag = r.u8()?;
        let mut names = Vec::new();
        for _ in 0..r.u32()? {
            names.push(text(r)?);
        }
        let from = match tag {
            0 => ComputedFrom::Properties(names),
            1 => ComputedFrom::RowsReadingAllBut(names.into_iter().collect()),
            _ => return None,
        };
        let iterations = r.u32()?;
        let (graphalytics, converged, exact) = (r.u8()? != 0, r.u8()? != 0, r.u8()? != 0);
        let kind = r.u8().filter(|k| *k <= 5)?;
        let header = Header {
            key,
            algorithm,
            owner,
            from,
            iterations,
            graphalytics,
            converged,
            outside: r.u64()?,
            relationships: r.u64()?,
            nodes: r.u64()?,
            kind,
            values: r.u64()?,
            starts: r.u64()?,
            compared: r.u64()?,
            left_out: r.u64()?,
            exact,
        };
        r.done().then_some(header)
    }

    /// What the result holds in memory: [`AlgoResult::bytes`], from the counts.
    pub(super) fn bytes(&self) -> u64 {
        let each = match self.kind {
            3 => 16,
            5 => 12,
            _ => 8,
        };
        (self.nodes.saturating_add(self.starts)).saturating_mul(8).saturating_add(self.values.saturating_mul(each))
    }

    /// What it holds itself, for as long as the graph is open: its names,
    /// which a statement chose and nothing else bounds.
    fn named(&self) -> u64 {
        let names: usize = match &self.from {
            ComputedFrom::Properties(ps) => ps.iter().map(String::len).sum(),
            ComputedFrom::RowsReadingAllBut(unread) => unread.iter().map(String::len).sum(),
        };
        (self.key.len() + self.algorithm.len() + names) as u64
    }

    /// Whether a file of `size` bytes can hold as many values as this says,
    /// asked before room is made for them.
    fn fits(&self, size: u64) -> bool {
        let each = match self.kind {
            3 => 9,
            4 => 5,
            5 => 12,
            _ => 8,
        };
        (self.nodes.saturating_add(self.starts)).saturating_mul(8).saturating_add(self.values.saturating_mul(each)) <= size
    }
}

/// One kept result's file.
#[derive(Debug, Clone)]
pub(crate) struct KeptFile {
    pub(super) header: Header,
    /// Its name between the graph's coordinate and the extension.
    name: String,
    /// The number of the write that made it: another write of the same key has
    /// another.
    build: u64,
    /// The commit it was computed at, or [`EARLIER`].
    pub(super) as_of: u64,
}

/// The files of a graph's kept results, by the results' keys.
#[derive(Debug, Default)]
pub(crate) struct KeptFiles {
    files: BTreeMap<String, KeptFile>,
    /// Whether the directory was read.
    read: bool,
    /// Whether a file is there that is not among `files`: one that could not
    /// be read, or not be deleted.
    unlisted: bool,
    /// Whether the graph was dropped or its realm shredded: it keeps nothing
    /// from then on.
    closed: bool,
    /// Whether the graph is being opened: it is told what is encrypted, and
    /// nothing has been encrypted just now.
    opening: bool,
}

impl KeptFiles {
    pub(super) fn get(&self, key: &str) -> Option<&KeptFile> {
        self.files.get(key)
    }

    pub(super) fn holds(&self, key: &str) -> bool {
        self.files.contains_key(key)
    }

    pub(super) fn all(&self) -> impl Iterator<Item = (&String, &KeptFile)> {
        self.files.iter()
    }

    /// Know of none, and keep none again. The files are the dropper's to
    /// delete, once this has returned (`remove_namespace_sidecars`,
    /// `remove_realm_sidecars`).
    pub(super) fn close(&mut self) {
        self.files.clear();
        self.closed = true;
    }
}

/// Whether a result computed `from` may hold what property `name` holds.
pub(super) fn may_hold(from: &ComputedFrom, name: &str) -> bool {
    match from {
        ComputedFrom::Properties(ps) => ps.iter().any(|p| p == name),
        ComputedFrom::RowsReadingAllBut(unread) => !unread.contains(name),
    }
}

/// Who runs the statement of this thread, for the count of what each keeps:
/// one-way, and the same for every session where nobody logs on.
fn asking() -> [u8; 16] {
    let mut h = blake3::Hasher::new();
    h.update(b"engram: who keeps an algorithm's result\0");
    if let Some(who) = crate::embed::current_embed_caller().as_deref().and_then(|c| c.principal.as_ref()) {
        h.update(b"named\0");
        h.update(who.as_raw().as_bytes());
    }
    let mut owner = [0u8; 16];
    owner.copy_from_slice(&h.finalize().as_bytes()[..16]);
    owner
}

/// What the file of the result under `key` is called: a hash, since a key may
/// hold any character.
fn file_name(key: &str) -> String {
    let mut h = blake3::Hasher::new();
    h.update(b"engram: an algorithm's kept result\0");
    h.update(key.as_bytes());
    h.finalize().to_hex().as_str()[..32].to_string()
}

fn unkept(e: GraphError) -> CallError {
    CallError::Semantic(format!("the result was not kept: {e}"))
}

fn unread(why: impl std::fmt::Display) -> CallError {
    CallError::Semantic(format!("the graph's kept results could not be read: {why}"))
}

/// Why a file gave no result.
enum NotRead {
    /// Something of the statement's: a stop, or its share of the memory.
    Call(CallError),
    /// Something of the file's.
    File(Unloaded),
}

impl From<CallError> for NotRead {
    fn from(e: CallError) -> NotRead {
        NotRead::Call(e)
    }
}

impl From<Unloaded> for NotRead {
    fn from(e: Unloaded) -> NotRead {
        NotRead::File(e)
    }
}

/// A file's I/O failed: nothing is known of what it holds.
fn is_io(why: &str) -> bool {
    why.starts_with("unreadable")
}

fn malformed(what: &str) -> Unloaded {
    Unloaded::Refused(format!("not a kept result: {what}"))
}

type Put<'a> = dyn FnMut(&[u8]) -> Result<(), CallError> + 'a;

/// `items`, `width` bytes each as `one` writes them, a record at a time.
fn put_all<T>(items: &[T], width: usize, put: &mut Put<'_>, one: impl Fn(&mut Out, &T)) -> Result<(), CallError> {
    for part in items.chunks(RECORD / width) {
        check()?;
        let mut out = Out(Vec::with_capacity(part.len() * width));
        for item in part {
            one(&mut out, item);
        }
        put(&out.0)?;
    }
    Ok(())
}

/// The `count` items [`put_all`] wrote.
fn take_all<T>(
    from: &mut Reader<'_>,
    count: u64,
    width: usize,
    one: impl Fn(&mut In<'_>) -> Option<T>,
) -> Result<Vec<T>, NotRead> {
    let count = usize::try_from(count).map_err(|_| malformed("too many values"))?;
    let mut all = Vec::with_capacity(count);
    while all.len() < count {
        check().map_err(CallError::from)?;
        let record = from.next_record()?.ok_or_else(|| malformed("it ends early"))?;
        let mut rest = In(&record);
        for _ in 0..(count - all.len()).min(RECORD / width) {
            all.push(one(&mut rest).ok_or_else(|| malformed("a record cut short"))?);
        }
        if !rest.done() {
            return Err(malformed("a record too long").into());
        }
    }
    Ok(all)
}

/// Where in the keeping of a result a test's step runs
/// ([`set_kept_result_hook_for_test`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum KeptStep {
    /// The temporary file is there, and empty.
    Created,
    /// Every record is written.
    Written,
    /// The file is whole and on the disk, under its temporary name.
    Synced,
    /// It has its name, and the result is served.
    Kept,
}

#[cfg(any(test, feature = "race-hooks-for-test"))]
std::thread_local! {
    static HOOKS: std::cell::RefCell<Vec<(KeptStep, super::proc::AlgoPublishRaceHook)>> =
        const { std::cell::RefCell::new(Vec::new()) };
}

/// Run `hook` once, on this thread, where the next kept result has come to
/// `at`: where an `ENCRYPT`, a shred, a `DROP NAMESPACE` or another `mutate`
/// lands unseen. Only in a build with the `race-hooks-for-test` feature: a
/// build that serves has no hook to set.
#[doc(hidden)]
#[cfg(any(test, feature = "race-hooks-for-test"))]
pub fn set_kept_result_hook_for_test(at: KeptStep, hook: super::proc::AlgoPublishRaceHook) {
    HOOKS.with(|h| h.borrow_mut().push((at, hook)));
}

/// Run the hook a test set at `at`, once.
#[cfg(any(test, feature = "race-hooks-for-test"))]
fn step(graph: &Graph, at: KeptStep) {
    let hook = HOOKS.with(|h| {
        let mut hooks = h.borrow_mut();
        hooks.iter().position(|(s, _)| *s == at).map(|i| hooks.remove(i).1)
    });
    if let Some(hook) = hook {
        hook(graph);
    }
}

/// None: a build that serves has no hook.
#[cfg(not(any(test, feature = "race-hooks-for-test")))]
fn step(_: &Graph, _: KeptStep) {}

/// Which results may be kept, and the keeping.
impl Graph {
    /// Where this graph's kept results are: beside its segments. A graph held
    /// in memory has nowhere, and neither has one read at a past point.
    fn kept_dir(&self) -> Option<PathBuf> {
        if self.view_ts().is_some() { None } else { self.retrieval_dir() }
    }

    fn kept_identity<'a>(&self, name: &'a str) -> Identity<'a> {
        Identity { kind: Kind::Kept, realm: self.realm(), ns: self.namespace(), index: name, token: 0 }
    }

    /// Whether a result computed `from` may hold the value of a property that
    /// is encrypted now, or an order over it.
    fn may_hold_what_is_encrypted(&self, from: &ComputedFrom) -> bool {
        self.column_catalog().columns.keys().any(|name| may_hold(from, name))
    }

    /// The graph's results, with every file of one known: what is said of a key,
    /// or done to it, is decided under this and by both.
    pub(super) fn results(&self) -> Result<RwLockWriteGuard<'_, ResultCache>, CallError> {
        let mut cache = self.algo_cache.borrow_mut();
        if let Some(dir) = self.kept_dir() {
            self.read_kept_files(&mut cache.files, &dir)?;
        }
        Ok(cache)
    }

    /// Whether the session is not served the result under `key`: said to
    /// nobody, and nothing it asks changes that result.
    pub(super) fn withholds(&self, cache: &ResultCache, key: &str) -> bool {
        cache.source(key).is_some_and(|from| !crate::access::serves_result(self, from))
    }

    /// Refuse `keep` where nothing could be kept, before the algorithm runs.
    pub(super) fn may_keep(&self, cfg: &AlgoConfig) -> Result<(), CallError> {
        let (true, Some(key)) = (cfg.keep, cfg.mutate_key.as_ref()) else {
            return Ok(());
        };
        if self.kept_dir().is_none() {
            return Err("`keep` writes a result beside the database's files, and this graph has none: it is held in \
                        memory alone. Use `mutate` without it."
                .into());
        }
        self.keepable(&self.algo_read(cfg, Vec::new()))?;
        let cache = self.results()?;
        self.one_more(&cache, key)
    }

    /// Refuse to keep a result that may hold an encrypted property's value.
    fn keepable(&self, from: &ComputedFrom) -> Result<(), CallError> {
        if !self.may_hold_what_is_encrypted(from) {
            return Ok(());
        }
        Err("`keep` is refused: the result is computed from rows, and the statement that made them could open an \
             encrypted property, whose value a file would outlive. Use `mutate` without it, or build the projection as \
             a session without DECRYPT."
            .into())
    }

    /// Whether `file` is counted against another result under `key`: not where
    /// it is the one that goes for it.
    fn stays(&self, file: &KeptFile, key: &str) -> bool {
        file.header.key != key || !crate::access::serves_result(self, &file.header.from)
    }

    /// Refuse a result under `key` past what the asking identity may keep. Its
    /// own are counted and nobody else's.
    fn one_more(&self, cache: &ResultCache, key: &str) -> Result<(), CallError> {
        let me = asking();
        let own = cache.files.files.values().filter(|f| f.header.owner == me && self.stays(f, key)).count();
        if own < KEPT_FOR_ONE {
            return Ok(());
        }
        Err(format!(
            "`keep` is refused: you keep {KEPT_FOR_ONE} results of this graph, the most one identity may. Drop one with \
             engram.algo.result.drop."
        )
        .into())
    }

    /// [`Graph::one_more`], and that all the graph's kept results together,
    /// by what they hold in memory and their names, stay within the results'
    /// size: on disk a result takes no more but a few bytes a record. Said
    /// without a number, since the sum holds results the session is not served.
    fn room_for(&self, cache: &ResultCache, header: &Header) -> Result<(), CallError> {
        self.one_more(cache, &header.key)?;
        let held = cache
            .files
            .files
            .values()
            .filter(|f| self.stays(f, &header.key))
            .map(|f| &f.header)
            .chain([header])
            .fold(0u64, |sum, h| sum.saturating_add(h.bytes()).saturating_add(h.named()));
        if held <= self.algo_cache_bytes() as u64 {
            return Ok(());
        }
        Err("`keep` is refused past ENGRAM_ALGO_CACHE_BYTES (the setting `algo_cache_bytes`), which bounds what a \
             graph's kept results hold together. Drop one, raise it, or use `mutate` without `keep`."
            .into())
    }

    /// Keep `result` under `key`, on disk and in memory, or refuse by name and
    /// leave the result under the key as it was.
    pub(super) fn keep_result(&self, key: &str, result: AlgoResult) -> Result<(), CallError> {
        let header = Header::of(key, &result);
        self.keepable(&header.from)?;
        self.room_for(&*self.results()?, &header)?;
        let dir = self.kept_dir().ok_or("`keep` has nowhere to write")?;
        let name = file_name(key);
        let build = self.kept_build()?;
        let mut file = self.write_kept(&dir, &name, build, &header, &result)?;
        let mut cache = self.results()?;
        // Under the lock whoever encrypts, drops or shreds takes: what they did
        // since the statement began is seen here, or they come after and find
        // the file.
        let goes = !self.may_keep_build_over(std::iter::empty());
        if goes || cache.files.closed || cache.forgotten_since(&header.from, statement_gen()) {
            counted!("algo.result not kept: a property it may be computed from was encrypted while it ran");
            return Err("the result was not kept: while it was computed its graph was dropped, or a property it may be \
                        computed from was encrypted"
                .into());
        }
        // Answered as any is, and changed for nobody: a refusal would say the
        // key holds a result.
        if self.withholds(&cache, key) {
            counted!("algo.result not kept: the result under its key is withheld from the session");
            return Ok(());
        }
        self.room_for(&cache, &header)?;
        let published = file.publish();
        if file.published() {
            cache.drop_key(key);
            let as_of = result.as_of;
            cache.files.files.insert(key.to_string(), KeptFile { header, name: name.clone(), build, as_of });
        }
        published.map_err(unkept)?;
        counted!("algo.result kept over a restart");
        cache.publish(key, Arc::new(result), self.algo_cache_bytes())?;
        drop(cache);
        step(self, KeptStep::Kept);
        Ok(())
    }

    /// A number no other write of this graph's has: from the sealing's own
    /// nonce where the store seals, and from the process's count of writes and
    /// the graph's commit point beside it. Nothing of the values is in it, since
    /// the file says it in the clear.
    fn kept_build(&self) -> Result<u64, CallError> {
        static WRITES: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let sealed = self
            .store
            .seal_retrieval_record(self.realm(), self.namespace(), b"a kept result's build", &[])
            .map_err(|e| unkept(GraphError::Store(e)))?;
        let mut h = blake3::Hasher::new();
        h.update(&sealed);
        h.update(&self.commit_point().to_be_bytes());
        h.update(&std::process::id().to_be_bytes());
        h.update(&WRITES.fetch_add(1, std::sync::atomic::Ordering::Relaxed).to_be_bytes());
        let mut build = [0u8; 8];
        build.copy_from_slice(&h.finalize().as_bytes()[..8]);
        Ok(u64::from_be_bytes(build))
    }

    /// The whole file under its temporary name, on the disk. Dropped before it
    /// is published it goes.
    fn write_kept<'a>(
        &'a self,
        dir: &Path,
        name: &'a str,
        build: u64,
        header: &Header,
        result: &AlgoResult,
    ) -> Result<Writer<'a>, CallError> {
        let mut buffers = Charge::new();
        buffers.set(BUFFERS.min(header.bytes().saturating_mul(3)))?;
        let mut w = Writer::create(&self.store, dir, self.kept_identity(name), build).map_err(unkept)?;
        step(self, KeptStep::Created);
        {
            let mut write = |plain: &[u8]| w.record(plain).map_err(unkept);
            let put: &mut Put<'_> = &mut write;
            put(&header.encode())?;
            put_all(&result.ids, 8, put, |o, id| o.u64(*id))?;
            match &result.values {
                AlgoValues::Float(v) => put_all(v, 8, put, |o, x| o.u64(x.to_bits()))?,
                AlgoValues::Id(v) | AlgoValues::Count(v) => put_all(v, 8, put, |o, x| o.u64(*x))?,
                AlgoValues::Distance(v) => put_all(v, 9, put, |o, x| {
                    o.u8(u8::from(x.is_some()));
                    o.u64(x.unwrap_or(0.0).to_bits());
                })?,
                AlgoValues::Depth(v) => put_all(v, 5, put, |o, x| {
                    o.u8(u8::from(x.is_some()));
                    o.u32(x.unwrap_or(0));
                })?,
                AlgoValues::Pairs(p) => {
                    put_all(&p.starts, 8, put, |o, x| o.u64(*x))?;
                    put_all(&p.others, 4, put, |o, x| o.u32(*x))?;
                    put_all(&p.scores, 8, put, |o, x| o.u64(x.to_bits()))?;
                }
            }
        }
        step(self, KeptStep::Written);
        w.close_off().map_err(unkept)?;
        step(self, KeptStep::Synced);
        Ok(w)
    }
}

/// Reading what was kept, and letting go of it.
impl Graph {
    /// `name`'s file opened, its first record read.
    fn open_kept<'a>(&'a self, dir: &Path, name: &'a str) -> Result<(Reader<'a>, Header), Unloaded> {
        let mut r = Reader::open(&self.store, dir, self.kept_identity(name))?;
        let first = r.next_record()?.ok_or_else(|| malformed("it is empty"))?;
        let header = Header::decode(&first).ok_or_else(|| malformed("its first record"))?;
        if file_name(&header.key) != name {
            return Err(malformed("it is another key's"));
        }
        if !header.fits(r.size()) {
            return Err(malformed("it says more values than it holds"));
        }
        Ok((r, header))
    }

    /// Read the first record of every file of this graph's, once, and delete
    /// each that can't be one of its own or may hold what is encrypted now: a
    /// crash came between the `ENCRYPT` and the deletion, or another build did
    /// the one and knew nothing of the other. How many were deleted.
    fn read_kept_files(&self, files: &mut KeptFiles, dir: &Path) -> Result<usize, CallError> {
        if files.read || files.closed {
            return Ok(0);
        }
        let mut removed = 0;
        for name in self.kept_names(dir).map_err(unread)? {
            if files.files.values().any(|f| f.name == name) {
                continue;
            }
            let gone = match self.open_kept(dir, &name) {
                Ok((r, header)) => {
                    if self.may_hold_what_is_encrypted(&header.from) {
                        counted!("algo.kept result removed: a property it may be computed from is encrypted");
                        true
                    } else {
                        let file = KeptFile { build: r.vintage(), as_of: EARLIER, name: name.clone(), header };
                        files.files.insert(file.header.key.clone(), file);
                        false
                    }
                }
                Err(Unloaded::Missing | Unloaded::Shredded) => false,
                // Its key is one the store never held: no wait brings it, and
                // the graph's other results are not to wait for it. Left, as a
                // file that can't be read is.
                Err(Unloaded::Failed(StoreError::ReadRefused(AtRestError::NoKey(_)))) => {
                    files.unlisted = true;
                    false
                }
                // Nothing is judged of a file whose keys are not to be had now:
                // no key is spoken of until it is.
                Err(Unloaded::Failed(e)) => return Err(unread(e)),
                Err(Unloaded::Refused(why)) if is_io(&why) => {
                    files.unlisted = true;
                    false
                }
                Err(Unloaded::Refused(_)) => {
                    counted!("algo.kept result removed: its file is not one this graph can use");
                    true
                }
            };
            if gone {
                removed += usize::from(self.remove_kept(files, dir, &name));
            }
        }
        files.read = true;
        Ok(removed)
    }

    /// The names of this graph's files of kept results, in order.
    fn kept_names(&self, dir: &Path) -> std::io::Result<Vec<String>> {
        let prefix = kept_prefix(self.realm(), self.namespace());
        let mut names = Vec::new();
        for entry in std::fs::read_dir(dir)? {
            let name = entry?.file_name();
            let name = name.to_str().and_then(|n| n.strip_prefix(prefix.as_str())).and_then(|n| n.strip_suffix(".egrx"));
            names.extend(name.map(str::to_string));
        }
        names.sort();
        Ok(names)
    }

    /// Delete the file called `name`; whether it is gone. One that can't be
    /// deleted is never served, and the next start tries again.
    fn remove_kept(&self, files: &mut KeptFiles, dir: &Path, name: &str) -> bool {
        match delete(&self.kept_identity(name).path(dir)) {
            Ok(()) => true,
            Err(e) => {
                files.unlisted = true;
                counted!("algo.kept result's file could not be removed");
                engram_observe::log_error!(
                    "[engram-graph] graph {}/{}: the file of a kept algorithm result could not be deleted: {e}. It is \
                     served to nobody, and the next start tries again",
                    self.realm().0,
                    self.namespace().0
                );
                false
            }
        }
    }

    /// Delete the file of the result under `key`, if it has one, before
    /// anything takes its place: an error leaves the result as it was.
    pub(super) fn let_go_of_kept(&self, cache: &mut ResultCache, key: &str) -> Result<(), CallError> {
        let (Some(file), Some(dir)) = (cache.files.get(key), self.kept_dir()) else {
            return Ok(());
        };
        delete(&self.kept_identity(&file.name).path(&dir))
            .map_err(|e| CallError::Semantic(format!("the file of the result under `{key}` could not be deleted: {e}")))?;
        cache.files.files.remove(key);
        Ok(())
    }

    /// Say that the graph is being opened, or no longer: what it is told of its
    /// encrypted properties meanwhile was so before.
    pub(crate) fn kept_results_while_opening(&self, opening: bool) {
        self.algo_cache.borrow_mut().files.opening = opening;
    }

    /// Property `name` has just been encrypted: drop every result that may hold
    /// its values or an order over them, from memory and from the disk, and
    /// have none that is being computed or written take its place.
    pub(crate) fn forget_results_of(&self, name: &str) {
        let mut cache = self.algo_cache.borrow_mut();
        cache.drop_computed_from(name, crate::interp::statement_seq_now());
        let Some(dir) = self.kept_dir() else {
            return;
        };
        let all_known = self.read_kept_files(&mut cache.files, &dir).is_ok() && !cache.files.unlisted;
        let gone: Vec<(String, String)> = cache
            .files
            .files
            .iter()
            .filter(|(_, f)| may_hold(&f.header.from, name))
            .map(|(key, f)| (key.clone(), f.name.clone()))
            .collect();
        for (key, file) in gone {
            counted!("algo.kept result removed: a property it may be computed from is encrypted");
            self.remove_kept(&mut cache.files, &dir, &file);
            cache.files.files.remove(&key);
        }
        // At an opening a file that can't be read is left, and served to nobody:
        // it may be read at the next, and is held then against what is encrypted.
        if all_known || cache.files.opening {
            return;
        }
        // What a file that can't be read was computed from is not known: it
        // goes, since a result can be computed again and a value that has left
        // can't be called back.
        for file in self.kept_names(&dir).unwrap_or_default() {
            if !cache.files.files.values().any(|f| f.name == file) {
                self.remove_kept(&mut cache.files, &dir, &file);
            }
        }
    }

    /// What a start does, before the graph serves a statement: every file is
    /// held against what is encrypted now. The count removed.
    pub(crate) fn sweep_kept_results(&self) -> usize {
        let Some(dir) = self.kept_dir() else {
            return 0;
        };
        let mut cache = self.algo_cache.borrow_mut();
        self.read_kept_files(&mut cache.files, &dir).unwrap_or(0)
    }

    /// The result under `key`, read from its file where it is not in memory,
    /// and what the statement is charged for one read so. `None` where there is
    /// none, or none the session is served: asked before a value is read.
    pub(super) fn result_under(&self, key: &str) -> Result<Option<(Arc<AlgoResult>, Charge)>, CallError> {
        for _ in 0..4 {
            let file = {
                let mut cache = self.results()?;
                if let Some(result) = cache.read(key) {
                    return Ok(Some((result, Charge::none())));
                }
                match cache.files.get(key) {
                    Some(file) => file.clone(),
                    None => return Ok(None),
                }
            };
            let Some(dir) = self.kept_dir().filter(|_| crate::access::serves_result(self, &file.header.from)) else {
                return Ok(None);
            };
            let mut held = Charge::new();
            held.set(file.header.bytes().saturating_add(BUFFERS.min(file.header.bytes().saturating_mul(3))))?;
            let read = self.read_kept(&dir, &file);
            let mut cache = self.results()?;
            // Dropped, or written again, while it was read.
            if cache.files.get(key).is_none_or(|f| f.build != file.build) {
                continue;
            }
            match read {
                Ok(result) => {
                    let result = Arc::new(result);
                    counted!("algo.kept result read again from its file");
                    cache.hold_again(key, &result, self.algo_cache_bytes());
                    held.set(file.header.bytes())?;
                    return Ok(Some((result, held)));
                }
                Err(NotRead::Call(e)) => return Err(e),
                Err(NotRead::File(Unloaded::Failed(e))) => return Err(unread(e)),
                Err(NotRead::File(Unloaded::Refused(why))) if is_io(&why) => return Err(unread(why)),
                Err(NotRead::File(_)) => {
                    counted!("algo.kept result removed: its file is not one this graph can use");
                    self.remove_kept(&mut cache.files, &dir, &file.name);
                    cache.files.files.remove(key);
                    return Ok(None);
                }
            }
        }
        Err(format!("the result under `{key}` was written again each time it was read: ask once more").into())
    }

    /// The whole of `file`.
    fn read_kept(&self, dir: &Path, file: &KeptFile) -> Result<AlgoResult, NotRead> {
        let (mut r, h) = self.open_kept(dir, &file.name)?;
        if r.vintage() != file.build || h != file.header {
            return Err(malformed("it is another write's").into());
        }
        let r = &mut r;
        let number = |i: &mut In<'_>| i.u64();
        let float = |i: &mut In<'_>| i.u64().map(f64::from_bits);
        let ids = take_all(r, h.nodes, 8, number)?;
        let values = match h.kind {
            0 => AlgoValues::Float(take_all(r, h.values, 8, float)?),
            1 => AlgoValues::Id(take_all(r, h.values, 8, number)?),
            2 => AlgoValues::Count(take_all(r, h.values, 8, number)?),
            3 => AlgoValues::Distance(take_all(r, h.values, 9, |i| {
                let there = i.u8()? != 0;
                let x = f64::from_bits(i.u64()?);
                Some(there.then_some(x))
            })?),
            4 => AlgoValues::Depth(take_all(r, h.values, 5, |i| {
                let there = i.u8()? != 0;
                let x = i.u32()?;
                Some(there.then_some(x))
            })?),
            _ => AlgoValues::Pairs(Pairs {
                starts: take_all(r, h.starts, 8, number)?,
                others: take_all(r, h.values, 4, |i| i.u32())?,
                scores: take_all(r, h.values, 8, float)?,
                compared: h.compared,
                left_out: h.left_out,
                exact: h.exact,
            }),
        };
        if r.next_record()?.is_some() {
            return Err(malformed("it goes on past its end").into());
        }
        // Every place a row is made from is one there is.
        let whole = match &values {
            AlgoValues::Pairs(p) => {
                let spans = p.starts.len() == ids.len() + 1
                    && p.starts[0] == 0
                    && p.starts.windows(2).all(|s| s[0] <= s[1])
                    && p.starts[ids.len()] == p.others.len() as u64;
                (spans || p.starts.len() + p.others.len() == 0) && p.others.iter().all(|o| (*o as usize) < ids.len())
            }
            v => v.len() == ids.len(),
        };
        if !whole {
            return Err(malformed("its counts don't agree").into());
        }
        Ok(AlgoResult {
            algorithm: h.algorithm,
            ids,
            values,
            as_of: file.as_of,
            iterations: h.iterations,
            graphalytics: h.graphalytics,
            converged: h.converged,
            outside: h.outside,
            relationships: h.relationships,
            // A summary's, which `stats` alone answers and no kept result does.
            extra: Vec::new(),
            computed_from: h.from,
        })
    }
}

/// Delete the file at `path`, for good: its directory is synced, so a power
/// loss does not bring it back. One that is not there is deleted.
fn delete(path: &Path) -> std::io::Result<()> {
    match std::fs::remove_file(path) {
        Ok(()) => engram_log::sync_parent_dir(path),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(e),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A read that failed says nothing of its file, which stays; one that met the
    /// file's end where a record should be says that it was cut short.
    #[test]
    fn a_read_that_failed_is_not_a_damaged_file() {
        use std::io::ErrorKind::{Interrupted, Other, OutOfMemory, PermissionDenied, UnexpectedEof};
        for (kind, passes) in
            [(UnexpectedEof, false), (Other, true), (Interrupted, true), (OutOfMemory, true), (PermissionDenied, true)]
        {
            let Unloaded::Refused(why) = crate::retrieval_sidecar::not_read(&kind.into()) else {
                panic!("{kind:?} is no refusal");
            };
            assert_eq!(is_io(&why), passes, "{kind:?}: {why}");
        }
    }

    fn header(from: ComputedFrom, values: AlgoValues) -> Header {
        let r = AlgoResult {
            algorithm: "engram.algo.x".into(),
            ids: vec![3, 4],
            values,
            as_of: 7,
            iterations: 2,
            graphalytics: false,
            converged: true,
            outside: 1,
            relationships: 9,
            extra: Vec::new(),
            computed_from: from,
        };
        let h = Header::of("a key", &r);
        assert_eq!(h.bytes(), r.bytes() as u64, "what it says it holds is what the result holds");
        h
    }

    #[test]
    fn a_first_record_reads_back_whole_and_no_other_does() {
        let pairs = Pairs { starts: vec![0, 1, 1], others: vec![1], scores: vec![0.5], compared: 2, left_out: 0, exact: true };
        for h in [
            header(ComputedFrom::Properties(vec!["w".into(), "v".into()]), AlgoValues::Distance(vec![None, Some(1.5)])),
            header(ComputedFrom::RowsReadingAllBut(["fee".to_string()].into()), AlgoValues::Depth(vec![Some(1), None])),
            header(ComputedFrom::Properties(Vec::new()), AlgoValues::Pairs(pairs)),
        ] {
            let record = h.encode();
            assert_eq!(Header::decode(&record).as_ref(), Some(&h));
            for cut in 0..record.len() {
                assert_eq!(Header::decode(&record[..cut]), None, "cut at {cut}");
            }
            let mut longer = record.clone();
            longer.push(0);
            assert_eq!(Header::decode(&longer), None, "with a byte more");
            assert!(!Header { values: u64::MAX, ..h.clone() }.fits(1 << 20), "it says more than any file holds");
        }
    }
}
