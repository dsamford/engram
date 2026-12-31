//! The built-in embedder: `ai.text.embed(text, 'builtin')`, answered in this
//! process by a small model whose folder was named, with no other service.
//!
//! It is OFF until a folder is named (`--embed-builtin DIR`, or
//! `--embed-builtin-own DIR` for a model this build does not know). Nothing is
//! fetched, at a start or later. The folder's files are held against the lengths
//! and the sums `engram-embed` names before anything in them is read; of
//! somebody's own model the sums are taken as the folder is named, and are part
//! of the name of its space.
//!
//! # For occasional use
//!
//! It computes on the thread of the statement that asks, one text at a time in
//! the whole process, however many ask and however many databases a program has:
//!
//! * the turn goes round the tenants, text by text, so that one that asks for
//!   much keeps nobody waiting for longer than a text;
//! * a statement has one place, however many threads run its parts and however
//!   often it asks: they ask one after another, and between two of its rows
//!   nobody takes it. Of a database's engine workers, which are held for as long as
//!   their statements compute or wait here, at most half have one, and one at the
//!   least; and where several tenants ask, the last place is kept for one that has
//!   none;
//! * a call has at most [`MOST_TEXTS`] texts and [`MOST_TOKENS`] words, a text at
//!   most [`LONGEST`]; a tenant has at most [`MOST_TOKENS`] words standing, and all
//!   together [`MOST_STANDING`]; one that has not begun after [`BEGINS_WITHIN`],
//!   or then waits [`WAITS_AT_MOST`] for one turn, is sent away. Each refusal says that
//!   an embedding service is what more takes;
//! * a statement told to stop ends within a part of a layer, as it waits, or as
//!   it reads the model.
//!
//! # Its memory
//!
//! The model is read as it is named, to be checked, and stands once however many
//! graphs and tenants there are. It goes after [`UNUSED`] without a call, and
//! before anything else when the memory reclaim asks, which waits for no reading
//! of it. The next call reads it again where there is room for it below the line
//! the reclaim brings memory back to, which the block cache may make, and not
//! within [`AFTER_A_RECLAIM`] of having been taken; where there is none it is
//! refused, and room is not looked for again within that time. A reading that
//! fails is not tried again for as long, and for twice as long each time after.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex, MutexGuard, PoisonError, TryLockError, Weak};
use std::time::{Duration, Instant};

use engram_embed::known::{COMPUTATION, MOST_BYTES, NAMES, POOLING};
use engram_embed::{Files, KNOWN, Known, Model, Stopped, Tokens};
use engram_graph::embed::{EmbedCaller, EmbedError, Embedded, Embedder};

/// The name it is asked by.
pub const NAME: &str = "builtin";

/// The most texts of a call.
pub const MOST_TEXTS: usize = 64;
/// The most words of a text, with the marks of its beginning and its end.
pub const LONGEST: usize = 512;
/// The most bytes of a text: past them it is not cut into words to be counted.
pub const MOST_TEXT_BYTES: usize = 64 << 10;
/// The most words of a call, and the most a tenant has standing.
pub const MOST_TOKENS: usize = 2_048;
/// The most words standing, all tenants' together.
pub const MOST_STANDING: usize = 8_192;
/// How long a statement waits for its first turn.
pub const BEGINS_WITHIN: Duration = Duration::from_secs(5);
/// How long a statement that has begun waits for one turn. Turns go round the
/// tenants and their statements, text by text, so that a wait is one text of each
/// of the others: it is as long as this only where one of them hangs. The waits are
/// not added up, nor is what the statement computes counted: that ends with its own
/// time limit or its stop, and how many workers wait here is bounded by the places.
pub const WAITS_AT_MOST: Duration = Duration::from_secs(20);
/// How long a statement that has asked keeps its place without asking again: it is
/// at its next row by then, or at other work.
const KEEPS_ITS_PLACE: Duration = Duration::from_secs(1);
/// How long the model may take to be read again.
const READ_WITHIN: Duration = Duration::from_secs(30);
/// How long the model stays without a call.
pub const UNUSED: Duration = Duration::from_secs(600);
/// How long it is not read again once the memory reclaim took it, or no room was
/// found for it.
pub const AFTER_A_RECLAIM: Duration = Duration::from_secs(10);

/// How often one that waits looks whether it was told to stop.
const LOOK: Duration = Duration::from_millis(20);

/// Every one of the process, for the memory line and the reclaim.
static ALL: Mutex<Vec<Weak<BuiltIn>>> = Mutex::new(Vec::new());

/// Whose turn it is to compute, in the whole process, and what tells those that
/// wait that one has ended.
static TURNS: Mutex<Turns> = Mutex::new(Turns::new());
static TURN_ENDS: Condvar = Condvar::new();

/// A tenant: the number of the database it asks in, of which a process may have
/// several, and its realm there.
type Who = (u64, u32);

/// How often a part of a statement waited for another part of it that asked: what
/// a test tells by that more than one thread did.
static WAITED_FOR_ITS_OWN: AtomicU64 = AtomicU64::new(0);

/// See [`WAITED_FOR_ITS_OWN`].
#[doc(hidden)]
#[must_use]
pub fn waited_for_its_own() -> u64 {
    WAITED_FOR_ITS_OWN.load(Ordering::Relaxed)
}

/// A number no other has in this process.
struct Number(u64);

impl Number {
    fn new() -> Number {
        static NEXT: AtomicU64 = AtomicU64::new(1);
        Number(NEXT.fetch_add(1, Ordering::Relaxed))
    }
}

impl Drop for Number {
    fn drop(&mut self) {
        lock(&TURNS).only.remove(&self.0);
    }
}

/// A built-in embedder as one database has it: its model is shared with any other
/// opened from the same options, its tenants and its places are not.
struct Opened {
    of: Arc<BuiltIn>,
    number: Number,
    /// The engine workers that run the statements that ask.
    workers: usize,
}

impl Opened {
    fn new(of: &Arc<BuiltIn>, workers: usize) -> Opened {
        Opened {
            number: Number::new(),
            of: Arc::clone(of),
            workers,
        }
    }
}

impl Embedder for Opened {
    fn embed(&self, texts: &[String], space: Option<&str>) -> Result<Embedded, EmbedError> {
        self.of.answer(self.number.0, places(self.workers), texts, space)
    }

    fn dimension(&self) -> Option<usize> {
        self.of.dimension()
    }

    fn space(&self) -> Option<String> {
        self.of.space()
    }
}

/// `embedders` for one database that is opened, whose statements `workers` engine
/// workers run: those among them that are built in, each as its own.
pub(crate) fn opened(embedders: &[(String, Arc<dyn Embedder>)], workers: usize) -> Vec<(String, Arc<dyn Embedder>)> {
    let all: Vec<Arc<BuiltIn>> = lock(&ALL).iter().filter_map(Weak::upgrade).collect();
    let its = |e: &Arc<dyn Embedder>| -> Arc<dyn Embedder> {
        match all.iter().find(|b| std::ptr::addr_eq(Arc::as_ptr(e), Arc::as_ptr(b))) {
            Some(b) => Arc::new(Opened::new(b, workers)),
            None => Arc::clone(e),
        }
    };
    embedders.iter().map(|(name, e)| (name.clone(), its(e))).collect()
}

/// Of `workers` engine workers, how many may be held by statements that ask: half,
/// so that the others go on with what does not, and one at the least.
fn places(workers: usize) -> usize {
    (workers / 2).max(1)
}

/// A statement that has asked, for as long as it runs.
struct Statement {
    /// Whose it is: gone when the statement is, and no other lies where it lay
    /// while this is here.
    by: Weak<EmbedCaller>,
    who: Who,
    /// Whether a call of it goes on, and when the last one ended.
    asks: bool,
    asked: Instant,
    waited: Waited,
}

impl Statement {
    /// Whether it has a place while no call of it goes on.
    fn keeps_its_place(&self) -> bool {
        !self.asks && self.by.strong_count() > 0 && self.asked.elapsed() < KEEPS_ITS_PLACE
    }
}

/// How long a statement has waited so far, and whether it has begun to compute.
#[derive(Clone, Copy, Default)]
struct Waited {
    so_far: Duration,
    begun: bool,
}

impl Waited {
    /// How long it may wait at once: to begin what is left of its time for that, and
    /// then for each turn anew.
    fn left(&self) -> Duration {
        if self.begun { WAITS_AT_MOST } else { BEGINS_WITHIN.saturating_sub(self.so_far) }
    }
}

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

/// [`lock`], where nobody has it.
fn free<T>(m: &Mutex<T>) -> Option<MutexGuard<'_, T>> {
    match m.try_lock() {
        Ok(held) => Some(held),
        Err(TryLockError::Poisoned(held)) => Some(held.into_inner()),
        Err(TryLockError::WouldBlock) => None,
    }
}

/// The built-in embedder over one folder.
pub struct BuiltIn {
    /// For whoever asks it without a database.
    number: Number,
    dir: PathBuf,
    cut: Option<usize>,
    known: Option<&'static Known>,
    /// The files' sums as they were when the folder was named.
    sums: Vec<String>,
    space: String,
    length: usize,
    /// What the maker wants set before a text, where the folder says so.
    prompts: Option<String>,
    /// Held for as long as the model is read.
    model: Mutex<Held>,
    /// What the model takes, and what of it stands now: read without waiting for
    /// `model`, by those that look at the whole server's memory.
    size: usize,
    stands: AtomicUsize,
}

struct Held {
    model: Option<Arc<Model>>,
    asked: Instant,
    /// When it may be read again, and why not before.
    not_before: Option<(Instant, &'static str)>,
    /// How often in a row it could not be read.
    failed: u32,
}

/// Why the model is not read again for a while.
const SHORT: &str = "memory was short for `builtin` a moment ago: ask again in some seconds";
const UNREAD: &str = "`builtin` could not read its model again a moment ago: the server's log says why";

/// How long the model is left unread once it could not be read `failed` times.
fn left_unread(failed: u32) -> Duration {
    AFTER_A_RECLAIM.saturating_mul(1 << failed.saturating_sub(1).min(6)).min(UNUSED)
}

/// Who computes, who waits, and how much stands.
struct Turns {
    busy: bool,
    /// Those that wait, in the order they came: a number of their own, and their
    /// tenant.
    waiting: Vec<(u64, Who)>,
    next: u64,
    /// Whose turn was the last.
    last: Who,
    /// What stands of each tenant.
    standing: BTreeMap<Who, Standing>,
    /// The statements that run and have asked.
    statements: Vec<Statement>,
    /// Of each embedder, the one realm that has ever asked it, or none where
    /// several have.
    only: BTreeMap<u64, Option<u32>>,
}

/// What a tenant has standing.
#[derive(Default)]
struct Standing {
    calls: usize,
    words: usize,
}

impl Turns {
    const fn new() -> Turns {
        Turns {
            busy: false,
            waiting: Vec::new(),
            next: 0,
            last: (0, 0),
            standing: BTreeMap::new(),
            statements: Vec::new(),
            only: BTreeMap::new(),
        }
    }

    /// Whose turn it is: the first that waits of the tenant after the last one
    /// served, in the order of their numbers, and round again.
    fn whose(&self) -> Option<u64> {
        self.waiting
            .iter()
            .min_by_key(|(n, realm)| (*realm <= self.last, *realm, *n))
            .map(|(n, _)| *n)
    }

    /// `who` asks.
    fn seen(&mut self, who: Who) {
        let only = self.only.entry(who.0).or_insert(Some(who.1));
        *only = only.filter(|one| *one == who.1);
    }

    /// Whether `realm` may have a call more, of the `most` its embedder has: where
    /// several tenants ask, the last place is for one that has none, so that no one
    /// tenant has them all.
    fn admits(&self, realm: Who, most: usize) -> bool {
        let of = |who: &dyn Fn(Who) -> bool| -> usize {
            let calls: usize = self.standing.iter().filter(|(w, _)| who(**w)).map(|(_, s)| s.calls).sum();
            calls + self.statements.iter().filter(|s| who(s.who) && s.keeps_its_place()).count()
        };
        let calls = of(&|who| who.0 == realm.0);
        let kept = usize::from(self.only.get(&realm.0) == Some(&None) && of(&|who| who == realm) > 0);
        calls + kept < most
    }

    /// Whether `more` words of `who` may stand beside those that do.
    fn has_room(&self, who: Who, more: usize) -> bool {
        let all: usize = self.standing.values().map(|s| s.words).sum();
        let its = self.standing.get(&who).map_or(0, |s| s.words);
        its + more <= MOST_TOKENS && all + more <= MOST_STANDING
    }
}

/// How many bytes are read or summed between two looks at a stop.
const A_PIECE: usize = 4 << 20;
/// The reading of a model was told to stop.
const STOPPED: &str = "told to stop";

/// The SHA-256 of `bytes`, in small hex digits.
fn sum_of(bytes: &[u8], stop: &dyn Fn() -> bool) -> Result<String, String> {
    let mut sum = ring::digest::Context::new(&ring::digest::SHA256);
    for piece in bytes.chunks(A_PIECE) {
        if stop() {
            return Err(STOPPED.to_string());
        }
        sum.update(piece);
    }
    Ok(sum.finish().as_ref().iter().map(|b| format!("{b:02x}")).collect())
}

/// The file `name` of `dir`, of `due` bytes or, where none are due, of `most` at
/// the most: its length is read before any memory is taken for it.
fn read(dir: &Path, name: &str, due: Option<u64>, most: u64, stop: &dyn Fn() -> bool) -> Result<Vec<u8>, String> {
    use std::io::Read;
    let path = dir.join(name);
    let said = |e: std::io::Error| format!("{}: {e}", path.display());
    // Asked before it is opened, too: a pipe would wait for whoever writes to it.
    if !std::fs::metadata(&path).map_err(said)?.is_file() {
        return Err(format!("{} is no file", path.display()));
    }
    let file = std::fs::File::open(&path).map_err(said)?;
    let meta = file.metadata().map_err(said)?;
    let len = meta.len();
    if !meta.is_file() || len > most || due.is_some_and(|d| d != len) {
        return Err(match due {
            Some(d) => format!("{} is {len} bytes long, and {d} are due", path.display()),
            None => format!("{} is no file of at most {most} bytes", path.display()),
        });
    }
    let mut bytes = Vec::new();
    bytes
        .try_reserve_exact(len as usize + 1)
        .map_err(|_| format!("there is no memory for the {len} bytes of {}", path.display()))?;
    // One byte more than is due: a file that grew meanwhile is seen.
    let mut file = file.take(len + 1);
    while (&mut file).take(A_PIECE as u64).read_to_end(&mut bytes).map_err(said)? > 0 {
        if stop() {
            return Err(STOPPED.to_string());
        }
    }
    if bytes.len() as u64 != len {
        return Err(format!("{} changed as it was read", path.display()));
    }
    Ok(bytes)
}

/// That the folder of somebody's own model, where it says what its vectors go
/// through (`modules.json`), names nothing that is not computed here: with a
/// layer more after it, a vector would be another and look the same.
fn nothing_more(dir: &Path) -> Result<(), String> {
    const FILE: &str = "modules.json";
    #[derive(serde::Deserialize)]
    struct Part {
        #[serde(rename = "type")]
        kind: String,
    }
    match std::fs::metadata(dir.join(FILE)) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        _ => {}
    }
    let parts: Vec<Part> = serde_json::from_slice(&read(dir, FILE, None, 64 << 10, &|| false)?).map_err(|e| format!("{FILE} cannot be read: {e}"))?;
    let known = |kind: &str| matches!(kind.rsplit('.').next(), Some("Transformer" | "Pooling" | "Normalize"));
    match parts.iter().find(|p| !known(&p.kind)) {
        Some(p) => Err(format!(
            "{FILE} puts a vector through `{}`, which is not computed here",
            p.kind.chars().take(128).flat_map(char::escape_debug).collect::<String>()
        )),
        None => Ok(()),
    }
}

/// That the folder of somebody's own model does not have a text's capitals made
/// small first (`sentence_bert_config.json`), which is not done here.
fn as_written(dir: &Path) -> Result<(), String> {
    const FILE: &str = "sentence_bert_config.json";
    #[derive(serde::Deserialize)]
    struct Said {
        #[serde(default)]
        do_lower_case: Option<bool>,
    }
    match std::fs::metadata(dir.join(FILE)) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        _ => {}
    }
    let said: Said = serde_json::from_slice(&read(dir, FILE, None, 64 << 10, &|| false)?).map_err(|e| format!("{FILE} cannot be read: {e}"))?;
    if said.do_lower_case == Some(true) {
        return Err(format!("{FILE} has `do_lower_case`: a text's capitals are made small first, which is not done here"));
    }
    Ok(())
}

/// What the maker of somebody's own model wants set before a text, where the
/// folder says so (`config_sentence_transformers.json`). It is not added here, so
/// it is told: a vector without it looks like any other and finds less.
fn prompts(dir: &Path) -> Result<Option<String>, String> {
    const FILE: &str = "config_sentence_transformers.json";
    #[derive(serde::Deserialize)]
    struct Said {
        #[serde(default)]
        prompts: Option<BTreeMap<String, Option<String>>>,
    }
    match std::fs::metadata(dir.join(FILE)) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        _ => {}
    }
    let said: Said = serde_json::from_slice(&read(dir, FILE, None, 64 << 10, &|| false)?).map_err(|e| format!("{FILE} cannot be read: {e}"))?;
    let short = |s: &str| s.chars().take(200).flat_map(char::escape_debug).collect::<String>();
    let all: Vec<String> = said
        .prompts
        .unwrap_or_default()
        .iter()
        .filter_map(|(kind, p)| Some((kind, p.as_deref().filter(|p| !p.is_empty())?)))
        .take(8)
        .map(|(kind, p)| format!("\"{}\" ({})", short(p), short(kind)))
        .collect();
    Ok((!all.is_empty()).then(|| all.join(", ")))
}

/// Which known model `dir` holds, by the lengths of its files; a file of another
/// length or sum is said when it is read.
fn which(dir: &Path) -> Result<&'static Known, String> {
    let len = |name: &str| std::fs::metadata(dir.join(name)).map(|m| m.len()).ok();
    let weights = len(NAMES[2]);
    KNOWN.iter().find(|k| Some(k.files[2].bytes) == weights).ok_or_else(|| {
        let names: Vec<&str> = KNOWN.iter().map(|k| k.name).collect();
        format!(
            "{} holds none of the models this build knows ({}): `embed-model show` says which files they are made of. A model of \
             your own is named with `--embed-builtin-own`",
            dir.display(),
            names.join(", ")
        )
    })
}

/// The files the folder `dir` is read by.
#[must_use]
pub fn files(dir: &Path) -> Vec<PathBuf> {
    NAMES.iter().copied().chain([POOLING]).map(|n| dir.join(n)).collect()
}

impl BuiltIn {
    /// Of the folder `dir`: its files read, held against their sums, and checked.
    /// `own`: a model this build does not know, by whoever names it their own;
    /// `cut`: how many numbers its vectors are cut to, where the model says they
    /// may be.
    pub fn open(dir: &Path, own: bool, cut: Option<usize>) -> Result<Arc<BuiltIn>, String> {
        let known = if own { None } else { Some(which(dir)?) };
        if own {
            nothing_more(dir)?;
            as_written(dir)?;
        }
        let prompts = if own { prompts(dir)? } else { None };
        let (model, sums) = load(dir, known, cut, None, &|| false)?;
        let length = model.length();
        let space = match known {
            Some(k) => k.space.to_string(),
            None => format!("own@{COMPUTATION}-{}", &sum_of(sums.join(" ").as_bytes(), &|| false)?[..16]),
        };
        let space = if cut.is_some() { format!("{space}/{length}") } else { space };
        let built_in = Arc::new(BuiltIn {
            number: Number::new(),
            dir: dir.to_path_buf(),
            cut,
            known,
            sums,
            space,
            length,
            prompts,
            size: model.held(),
            stands: AtomicUsize::new(model.held()),
            model: Mutex::new(Held {
                model: Some(Arc::new(model)),
                asked: Instant::now(),
                not_before: None,
                failed: 0,
            }),
        });
        let mut all = lock(&ALL);
        all.retain(|b| b.strong_count() > 0);
        all.push(Arc::downgrade(&built_in));
        drop(all);
        Ok(built_in)
    }

    /// One line on what it is, for the report of the start.
    #[must_use]
    pub fn said(&self) -> String {
        let what = self.known.map_or("a model of your own", |k| k.name);
        let before = match &self.prompts {
            Some(p) => format!(". Its maker wants words set before a text, which are not added: write them into the text yourself. They are {p}"),
            None => String::new(),
        };
        format!(
            "turns text into vectors in this process, by {what}, of {} numbers, in the space `{}`; for occasional use{before}",
            self.length, self.space
        )
    }

    /// The model, read again where it was given back.
    fn model(&self, waited: &mut Waited) -> Result<Arc<Model>, EmbedError> {
        // Another call may be reading it, which takes seconds: this one's
        // statement may be told to stop meanwhile.
        let began = Instant::now();
        let mut held = loop {
            if let Some(held) = free(&self.model) {
                break held;
            }
            if engram_graph::cancel_requested() {
                return Err(ended());
            }
            if began.elapsed() >= waited.left() {
                return Err(busy());
            }
            drop(TURN_ENDS.wait_timeout(lock(&TURNS), LOOK));
        };
        waited.so_far += began.elapsed();
        held.asked = Instant::now();
        if let Some(m) = &held.model {
            return Ok(Arc::clone(m));
        }
        if let Some((_, why)) = held.not_before.filter(|(then, _)| Instant::now() < *then) {
            return Err(EmbedError::Unavailable(why.to_string()));
        }
        // Room for the model, and for what stands beside it only while its word
        // list is read, which is some three times the list as it lies on the disk.
        let list = std::fs::metadata(self.dir.join(NAMES[1])).map_or(0, |m| m.len()).min(MOST_BYTES[1]);
        let Some(room) = engram_graph::build_budget::hold_room(
            (self.size as u64).saturating_add(3 * list),
            engram_graph::interp::MEMORY_RECLAIM_TARGET_PCT,
        ) else {
            // Not asked for again at once: each time costs the block cache what it can give.
            held.not_before = Some((Instant::now() + AFTER_A_RECLAIM, SHORT));
            return Err(EmbedError::Unavailable(format!(
                "there is no room in memory for the model of `{NAME}` now: ask again later, or give the server more memory"
            )));
        };
        // Named from here on: it is there before it can be used.
        self.stands.store(self.size, Ordering::Relaxed);
        let reads = Instant::now();
        let stop = || engram_graph::cancel_requested() || reads.elapsed() >= READ_WITHIN;
        let (model, _) = load(&self.dir, self.known, self.cut, Some(&self.sums), &stop).map_err(|e| {
            self.stands.store(0, Ordering::Relaxed);
            if engram_graph::cancel_requested() {
                return ended();
            }
            // Not read at every call: each would read and sum the whole of it.
            held.failed = held.failed.saturating_add(1);
            held.not_before = Some((Instant::now() + left_unread(held.failed), UNREAD));
            // The path is this server's, and for its log alone.
            engram_observe::log_warn!("[engram-server] the built-in embedder cannot read its model: {}", engram_observe::escape_for_log(&e));
            EmbedError::Unavailable(format!("`{NAME}` cannot read its model again: the server's log says why"))
        })?;
        room.taken_up_by(self.size as u64);
        (held.not_before, held.failed) = (None, 0);
        let model = Arc::new(model);
        held.model = Some(Arc::clone(&model));
        Ok(model)
    }

    /// The vectors of `texts`, asked for in the database of the number `number`, of
    /// whose statements `most` may have a place.
    fn call(&self, number: u64, most: usize, texts: &[String], space: Option<&str>) -> Result<Embedded, EmbedError> {
        if let Some(asked) = space.filter(|asked| *asked != self.space) {
            return Err(EmbedError::Refused(format!("`{NAME}` serves `{}`, not `{asked}`", self.space)));
        }
        if texts.len() > MOST_TEXTS {
            return Err(EmbedError::Refused(format!("{} texts are more than the {MOST_TEXTS} of a call. {FOR_MORE}", texts.len())));
        }
        let caller = engram_graph::embed::current_embed_caller();
        let realm: Who = (number, caller.as_ref().map_or(0, |c| c.realm));
        // A place among those that stand is taken before anything is read or
        // counted, so that what asks is bounded whatever it asks.
        let mut place = Place::taken(realm, caller, most)?;
        let model = self.model(&mut place.waited)?;
        let mut words = Vec::with_capacity(texts.len());
        for (i, text) in texts.iter().enumerate() {
            if engram_graph::cancel_requested() {
                return Err(ended());
            }
            let cut = if text.len() > MOST_TEXT_BYTES { Tokens::TooMany } else { model.tokens(text, LONGEST) };
            let Tokens::All(cut) = cut else {
                return Err(EmbedError::Refused(format!(
                    "text {i}, of {} bytes, is longer than the {} words `{NAME}` takes: embed it in parts",
                    text.len(),
                    LONGEST.min(model.longest())
                )));
            };
            place.stands_with(cut.len())?;
            words.push(cut);
        }
        let mut vectors = Vec::with_capacity(texts.len());
        for words in &words {
            let _turn = turn(realm, &mut place.waited, &Instant::now)?;
            match model.vector(words, &engram_graph::cancel_requested) {
                Ok(v) => vectors.push(v),
                Err(Stopped) => return Err(ended()),
            }
        }
        Ok(Embedded {
            space: self.space.clone(),
            vectors,
        })
    }

    /// Give the model back where nothing computes with it and nobody reads it, and,
    /// where a time is given, nobody has asked for it for so long; what it held, in
    /// bytes. Without one it is the reclaim that asks.
    fn give_back(&self, unused_for: Option<Duration>) -> u64 {
        let Some(mut held) = free(&self.model) else {
            return 0;
        };
        let idle = unused_for.is_none_or(|time| held.asked.elapsed() >= time);
        match &held.model {
            Some(m) if Arc::strong_count(m) == 1 && idle => {
                held.model = None;
                let bytes = self.stands.swap(0, Ordering::Relaxed) as u64;
                held.not_before = unused_for.is_none().then(|| (Instant::now() + AFTER_A_RECLAIM, SHORT));
                bytes
            }
            _ => 0,
        }
    }
}

/// What a refusal points to.
const FOR_MORE: &str = "It embeds a few texts now and then; for more, an embedding service is set up with `--embed-provider`";

fn ended() -> EmbedError {
    EmbedError::Unavailable(format!("the statement was ended while it waited for `{NAME}`"))
}

fn busy() -> EmbedError {
    EmbedError::Unavailable(format!("`{NAME}` is busy with other texts. {FOR_MORE}"))
}

/// Wait for the turn of `realm`, no longer than its statement may yet, by the
/// clock `now`.
fn turn(realm: Who, waited: &mut Waited, now: &dyn Fn() -> Instant) -> Result<Turn, EmbedError> {
    let began = now();
    let mut turns = lock(&TURNS);
    let mine = turns.next;
    turns.next += 1;
    turns.waiting.push((mine, realm));
    loop {
        if !turns.busy && turns.whose() == Some(mine) {
            turns.waiting.retain(|(n, _)| *n != mine);
            turns.busy = true;
            turns.last = realm;
            waited.so_far += now().duration_since(began);
            waited.begun = true;
            return Ok(Turn);
        }
        let late = now().duration_since(began) >= waited.left();
        if late || engram_graph::cancel_requested() {
            turns.waiting.retain(|(n, _)| *n != mine);
            drop(turns);
            // It may have been its turn, which is the next one's now.
            TURN_ENDS.notify_all();
            return Err(if late { busy() } else { ended() });
        }
        turns = TURN_ENDS.wait_timeout(turns, LOOK).unwrap_or_else(PoisonError::into_inner).0;
    }
}

/// The turn, given to the next as it goes.
struct Turn;

impl Drop for Turn {
    fn drop(&mut self) {
        lock(&TURNS).busy = false;
        TURN_ENDS.notify_all();
    }
}

/// A call's place among those that stand, and its words.
struct Place {
    realm: Who,
    /// Whose statement's it is: held, so that no other lies where it does.
    caller: Option<Arc<EmbedCaller>>,
    words: usize,
    /// What its statement has waited, this call's waiting included.
    waited: Waited,
}

impl Place {
    /// A place for the statement of `caller`, of the `most` there are. A statement
    /// has one: where another thread of its own has it, this one waits for that,
    /// and between two of its calls it keeps it, so that no luck of its threads, or
    /// of others', says whether it is refused.
    fn taken(realm: Who, caller: Option<Arc<EmbedCaller>>, most: usize) -> Result<Place, EmbedError> {
        let mut turns = lock(&TURNS);
        turns.seen(realm);
        let its = |s: &Statement| caller.as_ref().is_some_and(|c| std::ptr::eq(s.by.as_ptr(), Arc::as_ptr(c)));
        if turns.statements.iter().any(|s| its(s) && s.asks) {
            WAITED_FOR_ITS_OWN.fetch_add(1, Ordering::Relaxed);
        }
        while turns.statements.iter().any(|s| its(s) && s.asks) {
            if engram_graph::cancel_requested() {
                return Err(ended());
            }
            turns = TURN_ENDS.wait_timeout(turns, LOOK).unwrap_or_else(PoisonError::into_inner).0;
        }
        turns.statements.retain(|s| s.by.strong_count() > 0);
        let before = turns.statements.iter().position(its);
        let has_one = before.is_some_and(|at| turns.statements[at].keeps_its_place());
        if !has_one && !turns.admits(realm, most) {
            return Err(EmbedError::Unavailable(format!("`{NAME}` has as many calls waiting as it takes. {FOR_MORE}")));
        }
        let mut waited = Waited::default();
        match (before, &caller) {
            (Some(at), _) => {
                turns.statements[at].asks = true;
                waited = turns.statements[at].waited;
            }
            (None, Some(c)) => turns.statements.push(Statement {
                by: Arc::downgrade(c),
                who: realm,
                asks: true,
                asked: Instant::now(),
                waited,
            }),
            (None, None) => {}
        }
        turns.standing.entry(realm).or_default().calls += 1;
        Ok(Place {
            realm,
            caller,
            words: 0,
            waited,
        })
    }

    /// `more` words stand with it.
    fn stands_with(&mut self, more: usize) -> Result<(), EmbedError> {
        if self.words + more > MOST_TOKENS {
            return Err(EmbedError::Refused(format!("a call has at most {MOST_TOKENS} words. {FOR_MORE}")));
        }
        let mut turns = lock(&TURNS);
        // The same words for both: how many ask says nothing of who they are.
        if !turns.has_room(self.realm, more) {
            return Err(EmbedError::Unavailable(format!("`{NAME}` has as many words waiting as it takes. {FOR_MORE}")));
        }
        turns.standing.entry(self.realm).or_default().words += more;
        self.words += more;
        Ok(())
    }
}

impl Drop for Place {
    fn drop(&mut self) {
        let mut turns = lock(&TURNS);
        if let Some(caller) = &self.caller {
            if let Some(s) = turns.statements.iter_mut().find(|s| std::ptr::eq(s.by.as_ptr(), Arc::as_ptr(caller))) {
                (s.asks, s.asked, s.waited) = (false, Instant::now(), self.waited);
            }
        }
        if let Some(its) = turns.standing.get_mut(&self.realm) {
            its.calls -= 1;
            its.words -= self.words;
            if its.calls == 0 {
                turns.standing.remove(&self.realm);
            }
        }
        drop(turns);
        // Another thread of the statement may be waiting for it.
        TURN_ENDS.notify_all();
    }
}

/// The model of `dir`, and its files' sums: those of `known`, or those they had
/// `before`, or whatever they are.
fn load(dir: &Path, known: Option<&'static Known>, cut: Option<usize>, before: Option<&[String]>, stop: &dyn Fn() -> bool) -> Result<(Model, Vec<String>), String> {
    let mut sums = Vec::new();
    let mut file = |name: &str, at: usize, most: u64| -> Result<Vec<u8>, String> {
        let named = known.and_then(|k| k.files.get(at));
        let bytes = read(dir, name, named.map(|n| n.bytes), most, stop)?;
        let sum = sum_of(&bytes, stop)?;
        let due = named.map(|n| n.sha256).or_else(|| before.and_then(|b| b.get(at)).map(String::as_str));
        if let Some(due) = due.filter(|due| *due != sum) {
            return Err(format!("{} has the SHA-256 {sum}, and {due} is due: it is not used", dir.join(name).display()));
        }
        sums.push(sum);
        Ok(bytes)
    };
    let files = Files {
        config: file(NAMES[0], 0, MOST_BYTES[0])?,
        words: file(NAMES[1], 1, MOST_BYTES[1])?,
        weights: file(NAMES[2], 2, MOST_BYTES[2])?,
        pooling: if known.is_none() { Some(file(POOLING, 3, MOST_BYTES[0])?) } else { None },
    };
    let model = Model::of(known, files, cut).map_err(|e| format!("{}: {e}", dir.display()))?;
    model.check_until(stop).map_err(|e| format!("{}: {e}", dir.display()))?;
    Ok((model, sums))
}

impl BuiltIn {
    /// [`BuiltIn::call`], and its line in the log.
    fn answer(&self, number: u64, most: usize, texts: &[String], space: Option<&str>) -> Result<Embedded, EmbedError> {
        let said = self.call(number, most, texts, space);
        match &said {
            Ok(e) => crate::embed::log_answered(NAME, &e.space, texts),
            Err(e) => crate::embed::log_not_answered(NAME, texts.len(), e),
        }
        said
    }
}

/// As it is asked without a database: with half of the CPUs for places.
impl Embedder for BuiltIn {
    fn embed(&self, texts: &[String], space: Option<&str>) -> Result<Embedded, EmbedError> {
        self.answer(self.number.0, places(crate::available_cpus()), texts, space)
    }

    fn dimension(&self) -> Option<usize> {
        Some(self.length)
    }

    fn space(&self) -> Option<String> {
        Some(self.space.clone())
    }
}

fn each(mut f: impl FnMut(&BuiltIn)) {
    let all: Vec<Arc<BuiltIn>> = lock(&ALL).iter().filter_map(Weak::upgrade).collect();
    all.iter().for_each(|b| f(b));
}

/// How many models stand in memory, and what they hold.
#[must_use]
pub fn held() -> (usize, usize) {
    let (mut models, mut bytes) = (0, 0);
    each(|b| {
        let stands = b.stands.load(Ordering::Relaxed);
        models += usize::from(stands > 0);
        bytes += stands;
    });
    (models, bytes)
}

/// Give back what no call has asked for lately.
pub fn rest() {
    each(|b| {
        b.give_back(Some(UNUSED));
    });
}

/// Give back every model nothing computes with, for the memory reclaim; what
/// they held, in bytes.
pub fn let_go() -> u64 {
    let mut bytes = 0;
    each(|b| bytes += b.give_back(None));
    if bytes > 0 {
        engram_observe::log_line!("[engram-server] the built-in embedder gave back its model, {} MB: memory is short", bytes >> 20);
    }
    bytes
}

/// `embed-model show`: which models are known, and where their files come from.
#[must_use]
pub fn show() -> String {
    let mut out = String::from("Put the files of ONE of these models into a folder, by your own means, and name it with --embed-builtin DIR.\n");
    for k in &KNOWN {
        let all: u64 = k.files.iter().map(|f| f.bytes).sum();
        out.push_str(&format!(
            "\n{}\n  for {}; {} MB on disk\n  {}\n  space `{}`\n",
            k.name,
            k.good_for,
            all / 1_000_000,
            k.licence,
            k.space
        ));
        for (name, f) in NAMES.iter().zip(&k.files) {
            out.push_str(&format!("  {}{name}\n    {} bytes, SHA-256 {}\n", k.from, f.bytes, f.sha256));
        }
    }
    out
}

/// What the server's flags name, and the files it is read by: `--embed-builtin
/// DIR`, or `--embed-builtin-own DIR` with `--embed-builtin-length N`.
#[allow(clippy::type_complexity, reason = "the embedder and its files, for one caller")]
pub fn of_flags(
    known: Option<&str>,
    own: Option<&str>,
    length: Option<&str>,
) -> Result<Option<(Arc<BuiltIn>, Vec<PathBuf>)>, String> {
    let cut = match length {
        Some(n) => Some(n.parse::<usize>().map_err(|_| format!("--embed-builtin-length {n} is no number"))?),
        None => None,
    };
    let (dir, own) = match (known, own) {
        (Some(_), Some(_)) => return Err("a model this build knows, or one of your own, not both".to_string()),
        (Some(d), None) => (d, false),
        (None, Some(d)) => (d, true),
        (None, None) if cut.is_some() => return Err("--embed-builtin-length without a model".to_string()),
        (None, None) => return Ok(None),
    };
    if cut.is_some() && !own {
        return Err("the vectors of a model this build knows are not cut".to_string());
    }
    let dir = Path::new(dir);
    Ok(Some((BuiltIn::open(dir, own, cut)?, files(dir))))
}

/// `engram-server embed-model ..`: what the program prints, or why it can't.
pub fn command(args: &[String]) -> Result<String, String> {
    match args {
        [what] if what == "show" => Ok(show()),
        [what, dir] if what == "check" || what == "check-own" => BuiltIn::open(Path::new(dir), what == "check-own", None)
            .map(|b| format!("{dir} can be used: `{NAME}` {}\n", b.said())),
        _ => Err("embed-model show | check DIR | check-own DIR".to_string()),
    }
}

#[cfg(test)]
#[path = "../../engram-embed/tests/support/tiny.rs"]
mod tiny;

#[cfg(test)]
#[allow(clippy::disallowed_methods, reason = "a test waits as its reader would")]
mod tests {
    use super::tiny;
    use super::*;

    /// The made-up model, in a folder that goes with it, out of the reach of what
    /// other tests of this process have the memory reclaim give back.
    struct Alone(Arc<BuiltIn>, PathBuf);

    impl Alone {
        fn new(what: &str) -> Alone {
            let dir = std::env::temp_dir().join(format!("engram-builtin-{what}-{}", std::process::id()));
            tiny::PLAIN.write(&dir);
            let b = BuiltIn::open(&dir, true, None).unwrap_or_else(|e| panic!("the made-up model is refused: {e}"));
            Alone::of(b, dir)
        }

        fn of(b: Arc<BuiltIn>, dir: PathBuf) -> Alone {
            lock(&ALL).retain(|w| !std::ptr::eq(w.as_ptr(), Arc::as_ptr(&b)));
            Alone(b, dir)
        }
    }

    impl Drop for Alone {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.1);
        }
    }

    fn statement(realm: u32) -> Option<Arc<EmbedCaller>> {
        Some(Arc::new(EmbedCaller {
            principal: None,
            realm,
            namespace: 1,
            connection: 1,
        }))
    }

    /// Whoever computes or waits here holds an engine worker, and of a few they are
    /// never all; and two databases opened from the same options have each their own
    /// places, though they share the model.
    #[test]
    fn a_database_has_its_own_places_and_never_all_of_its_workers() {
        let dir = std::env::temp_dir().join(format!("engram-builtin-workers-{}", std::process::id()));
        tiny::PLAIN.write(&dir);
        let b = BuiltIn::open(&dir, true, None).unwrap_or_else(|e| panic!("the made-up model is refused: {e}"));
        let named: Vec<(String, Arc<dyn Embedder>)> =
            vec![(NAME.to_string(), b.clone()), ("other".to_string(), Arc::new(engram_graph::embed::HashEmbedder::new(8)))];
        let mut given = opened(&named, 2);
        let b = Alone::of(b, dir);
        assert!(Arc::ptr_eq(&given[1].1, &named[1].1), "another's embedder is not the one that was named");
        let through = given.remove(0).1;
        let texts = ["the".to_string()];
        assert_eq!(through.embed(&texts, None).expect("it answers"), b.0.embed(&texts, None).expect("it answers"));

        let (one, other) = (Opened::new(&b.0, 2), Opened::new(&b.0, 2));
        let place = Place::taken((one.number.0, 7), statement(7), places(2)).map_err(|e| e.to_string()).expect("a place");
        let said = one.embed(&texts, None).expect_err("both workers of two may be held");
        assert!(matches!(&said, EmbedError::Unavailable(why) if why.contains("as many calls waiting") && why.contains("--embed-provider")), "{said}");
        for e in [&other as &dyn Embedder, &*through] {
            assert!(e.embed(&texts, None).is_ok(), "two databases of the same options have the places of one");
        }
        drop(place);
        one.embed(&texts, None).expect("the place is free again");
    }

    /// By the count alone: whatever computes or waits, the other workers are free.
    #[test]
    fn the_places_of_a_few_workers() {
        assert_eq!([1, 2, 3, 4].map(places), [1, 1, 1, 2], "of 1, 2, 3 and 4 workers");
        assert_eq!(2 - places(2), 1, "with two workers none stays free");
    }

    /// A statement that asks for each of its rows has its place between two of them,
    /// and has begun once and for all.
    #[test]
    fn a_statement_keeps_its_place_and_has_begun_from_row_to_row() {
        let who = (u64::MAX - 1, 7);
        let its = statement(7);
        let mut first = Place::taken(who, its.clone(), 1).map_err(|e| e.to_string()).expect("a place");
        assert_eq!(first.waited.left(), BEGINS_WITHIN);
        first.waited = Waited {
            so_far: BEGINS_WITHIN,
            begun: true,
        };
        drop(first);
        assert!(Place::taken(who, statement(7), 1).is_err(), "another statement takes the place between two rows");
        let next = Place::taken(who, its.clone(), 1).map_err(|e| e.to_string()).expect("its place");
        assert_eq!(next.waited.left(), WAITS_AT_MOST, "a statement begins anew at each row");
        drop((next, its));
        let other = Place::taken(who, statement(7), 1).map_err(|e| e.to_string()).expect("the statement is over");
        assert_eq!(other.waited.left(), BEGINS_WITHIN, "a statement has another's waiting");
    }

    /// What a statement computes itself is not bounded here. The clock is the test's,
    /// 30 ms further after each text.
    #[test]
    fn a_statement_may_compute_for_longer_than_it_may_wait() {
        let (who, its) = ((u64::MAX - 2, 7), statement(7));
        let ahead = std::cell::Cell::new(Duration::ZERO);
        let clock = || Instant::now() + ahead.get();
        for row in 0..1_000 {
            let mut place = Place::taken(who, its.clone(), 1).map_err(|e| e.to_string()).expect("its place");
            let computes = turn(who, &mut place.waited, &clock);
            let computes = computes.unwrap_or_else(|e| panic!("what a statement computes is counted as waiting: row {row}: {e}"));
            ahead.set(ahead.get() + Duration::from_millis(30));
            drop(computes);
        }
        assert!(ahead.get() > WAITS_AT_MOST, "the rows fit into the time it may wait");
    }

    /// Two statements of a tenant that embed a thousand rows each, side by side, share
    /// the time and both end: each waits for one text of the other's at a time, 30 ms
    /// by the test's clock, and nobody adds that up.
    #[test]
    fn two_statements_side_by_side_both_end() {
        let who = (u64::MAX - 3, 7);
        let (began, ahead) = (Instant::now(), AtomicU64::new(0));
        let both = std::sync::Barrier::new(2);
        let rows = |its: Option<Arc<EmbedCaller>>| -> Result<(), String> {
            both.wait();
            let clock = || began + Duration::from_millis(ahead.load(Ordering::Relaxed));
            for row in 0..1_000 {
                let mut place = Place::taken(who, its.clone(), 2).map_err(|e| format!("row {row}: {e}"))?;
                let computes = turn(who, &mut place.waited, &clock).map_err(|e| format!("row {row}: {e}"))?;
                ahead.fetch_add(30, Ordering::Relaxed);
                drop(computes);
            }
            Ok(())
        };
        let (one, other) = std::thread::scope(|s| {
            let one = s.spawn(|| rows(statement(7)));
            let other = rows(statement(7));
            (one.join().expect("no panic"), other)
        });
        assert_eq!((one, other), (Ok(()), Ok(())), "one of two statements is refused in its middle");
        assert_eq!(ahead.load(Ordering::Relaxed), 60_000);
    }

    /// A turn that never comes back is not waited for without end: 20 s by the test's
    /// clock, a second further each time it is looked at.
    #[test]
    fn a_turn_that_never_comes_back_is_refused_by_name() {
        let who = (u64::MAX - 4, 7);
        let hangs = turn(who, &mut Waited::default(), &Instant::now).map_err(|e| e.to_string()).expect("a turn");
        let (began, looks) = (Instant::now(), std::cell::Cell::new(0u64));
        let clock = || {
            looks.set(looks.get() + 1);
            assert!(looks.get() < 100, "a turn that never comes back is waited for without end");
            began + Duration::from_secs(looks.get())
        };
        let mut begun = Waited {
            so_far: Duration::ZERO,
            begun: true,
        };
        let said = turn(who, &mut begun, &clock).map(drop).expect_err("the turn is held");
        drop(hangs);
        assert_eq!(looks.get(), 1 + WAITS_AT_MOST.as_secs(), "it is refused at another time");
        assert!(matches!(&said, EmbedError::Unavailable(why) if why.contains("`builtin` is busy")), "{said}");
    }

    /// The parts of one statement that run on several threads have one place
    /// between them: a part waits for the one before it and is not refused.
    #[test]
    fn a_statement_has_one_place_however_many_threads_ask() {
        let who = (u64::MAX, 7);
        let (its, other) = (statement(7), statement(7));
        let first = Place::taken(who, its.clone(), 1).map_err(|e| e.to_string()).expect("a place");
        assert!(Place::taken(who, other, 1).is_err(), "two statements have a place where there is one");
        std::thread::scope(|s| {
            let parts: Vec<_> = (0..3).map(|_| s.spawn(|| Place::taken(who, its.clone(), 1).map(drop).map_err(|e| e.to_string()))).collect();
            std::thread::sleep(Duration::from_millis(100));
            drop(first);
            for p in parts {
                assert_eq!(p.join().expect("no panic"), Ok(()), "a part of the statement that has the place was refused");
            }
        });
        assert!(!lock(&TURNS).standing.contains_key(&who), "a place was not given back");
    }

    /// One bound for all a statement waits before it begins, another's reading of the
    /// model included.
    #[test]
    fn a_call_that_has_waited_enough_waits_for_nothing_more() {
        let b = Alone::new("waits");
        let spent = || Waited {
            so_far: BEGINS_WITHIN,
            begun: false,
        };
        assert_eq!(Waited::default().left(), BEGINS_WITHIN);
        for what in ["a turn", "the model"] {
            let (tell, told) = std::sync::mpsc::channel::<()>();
            std::thread::scope(|s| {
                let (b, tell) = (&b.0, tell);
                s.spawn(move || {
                    // Whoever waits past its bound gets it in the end, and is seen.
                    if what == "a turn" {
                        let held = turn((b.number.0, 1), &mut Waited::default(), &Instant::now).map_err(|e| e.to_string());
                        tell.send(()).expect("heard");
                        std::thread::sleep(Duration::from_secs(1));
                        drop(held);
                    } else {
                        let held = lock(&b.model);
                        tell.send(()).expect("heard");
                        std::thread::sleep(Duration::from_secs(1));
                        drop(held);
                    }
                });
                told.recv().expect("it is held");
                let said = if what == "a turn" {
                    turn((b.number.0, 2), &mut spent(), &Instant::now).map(drop)
                } else {
                    b.model(&mut spent()).map(drop)
                };
                let said = said.expect_err(&format!("a call waits on for {what}")).to_string();
                assert!(said.contains("is busy"), "{said}");
            });
        }
    }

    #[test]
    fn each_limit_is_held_and_its_refusal_says_what_more_takes() {
        let b = Alone::new("limits");
        let ask = |texts: Vec<String>| b.0.embed(&texts, None).map(|e| e.vectors.len()).map_err(|e| e.to_string());
        assert_eq!(ask(vec!["a".to_string(); MOST_TEXTS]), Ok(MOST_TEXTS));
        let said = ask(vec!["a".to_string(); MOST_TEXTS + 1]).expect_err("a text more than a call has");
        assert!(said.contains("more than the 64") && said.contains("--embed-provider"), "{said}");
        // A letter is a word of the made-up list, and two marks go around a text.
        let of = |n: usize| "x".repeat(n - 2);
        assert_eq!(ask(vec![of(256); 8]), Ok(8), "2,048 words are a call");
        let said = ask([vec![of(256); 8], vec![of(3)]].concat()).expect_err("more words than a call has");
        assert!(said.contains("at most 2048 words") && said.contains("--embed-provider"), "{said}");
        let said = ask(vec![of(401)]).expect_err("a text longer than the model takes");
        assert!(said.contains("longer than the 400 words"), "{said}");

        // And what stands of a tenant, and of all.
        let mut t = Turns::new();
        let stands = |t: &mut Turns, who: Who, words| t.standing.insert(who, Standing { calls: 1, words });
        stands(&mut t, (1, 1), MOST_TOKENS - 10);
        assert!(t.has_room((1, 1), 10) && !t.has_room((1, 1), 11), "a tenant has more words standing than it may");
        for realm in 2..5 {
            stands(&mut t, (1, realm), MOST_TOKENS);
        }
        assert!(t.has_room((1, 9), 10) && !t.has_room((1, 9), 11), "more words stand than may, all together");
    }

    #[test]
    fn a_model_nobody_asks_for_is_given_back_after_its_time_and_read_again_at_once() {
        let b = Alone::new("unused");
        assert_eq!(b.0.give_back(Some(UNUSED)), 0, "a model asked for just now was given back");
        std::thread::sleep(Duration::from_millis(20));
        assert_eq!(b.0.give_back(Some(Duration::from_millis(20))), b.0.size as u64, "a model nobody asks for stays");
        b.0.embed(&["the".to_string()], None).expect("nothing keeps it from being read again");
    }

    #[test]
    fn a_reading_that_fails_is_tried_less_and_less() {
        let waits: Vec<u64> = (1..9).map(|n| left_unread(n).as_secs()).collect();
        assert_eq!(waits, [10, 20, 40, 80, 160, 320, 600, 600]);
        assert_eq!(left_unread(u32::MAX), UNUSED);
    }

    #[test]
    fn the_turn_goes_round_the_tenants() {
        let mut t = Turns {
            waiting: vec![(1, (1, 7)), (2, (1, 7)), (3, (1, 9)), (4, (1, 2)), (5, (2, 7))],
            last: (1, 7),
            ..Turns::new()
        };
        let mut order = Vec::new();
        while let Some(n) = t.whose() {
            let at = t.waiting.iter().position(|w| w.0 == n).expect("it waits");
            t.last = t.waiting.remove(at).1;
            order.push(n);
        }
        assert_eq!(order, [3, 5, 4, 1, 2], "a tenant had a second turn before another had its first");
    }

    #[test]
    fn no_tenant_has_every_place() {
        let mut t = Turns::new();
        t.seen((1, 7));
        t.standing.insert((1, 7), Standing { calls: 3, words: 0 });
        assert!(t.admits((1, 7), 4), "a place is kept for others where nobody else asks");
        t.standing.clear();
        t.seen((1, 9));
        let mut had = 0;
        while t.admits((1, 7), 4) {
            t.standing.entry((1, 7)).or_default().calls += 1;
            had += 1;
        }
        assert_eq!(had, 3, "one tenant's calls take every place there is");
        assert!(t.admits((1, 9), 4), "a tenant that has none finds no place");
        t.standing.entry((1, 9)).or_default().calls += 1;
        assert!(!t.admits((1, 2), 4), "more calls stand than may");
    }

    /// Whoever looks at the whole server's memory waits for no reading of a model.
    #[test]
    fn a_model_that_is_being_read_is_counted_and_not_waited_for() {
        let dir = std::env::temp_dir().join(format!("engram-builtin-read-{}", std::process::id()));
        tiny::PLAIN.write(&dir);
        let b = BuiltIn::open(&dir, true, None).unwrap_or_else(|e| panic!("the made-up model is refused: {e}"));
        lock(&ALL).retain(|w| !std::ptr::eq(w.as_ptr(), Arc::as_ptr(&b)));
        let reading = lock(&b.model);
        assert_eq!(b.give_back(None), 0);
        assert_eq!(b.stands.load(Ordering::Relaxed), b.size, "a model that stands is not counted while it is held");
        drop(reading);
        assert_eq!(b.give_back(None), b.size as u64);
        assert_eq!(b.stands.load(Ordering::Relaxed), 0);

        let more = "[{\"type\": \"sentence_transformers.models.Pooling\"}, {\"type\": \"sentence_transformers.models.Dense\"}]";
        std::fs::write(dir.join("modules.json"), more).expect("written");
        let said = BuiltIn::open(&dir, true, None).map(drop).expect_err("a model with a layer more was taken");
        assert!(said.contains("Dense"), "{said}");
        std::fs::remove_file(dir.join("modules.json")).expect("removed");

        let words = dir.join("config_sentence_transformers.json");
        std::fs::write(&words, "{\"prompts\": {\"query\": \"query: \", \"document\": \"\"}, \"default_prompt_name\": null}").expect("written");
        let b = BuiltIn::open(&dir, true, None).unwrap_or_else(|e| panic!("the made-up model is refused: {e}"));
        assert!(b.said().contains("\"query: \" (query)") && !b.said().contains("document"), "words the maker wants are not told: {}", b.said());
        std::fs::remove_file(&words).expect("removed");

        let small = dir.join("sentence_bert_config.json");
        std::fs::write(&small, "{\"max_seq_length\": 256, \"do_lower_case\": true}").expect("written");
        let said = BuiltIn::open(&dir, true, None).map(drop).expect_err("a model that wants its texts in small letters was taken");
        assert!(said.contains("do_lower_case"), "{said}");
        std::fs::write(&small, "{\"max_seq_length\": 256, \"do_lower_case\": false}").expect("written");
        BuiltIn::open(&dir, true, None).map(drop).unwrap_or_else(|e| panic!("the made-up model is refused: {e}"));
        std::fs::remove_file(&small).expect("removed");
        std::fs::remove_file(dir.join("config.json")).expect("removed");
        std::fs::create_dir(dir.join("config.json")).expect("a folder");
        let said = BuiltIn::open(&dir, true, None).map(drop).expect_err("a folder was read as a file");
        assert!(said.contains("is no file"), "{said}");
        let _ = std::fs::remove_dir_all(&dir);
    }
}
