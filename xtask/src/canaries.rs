//! `cargo xtask canaries` — every gate's canary is a change that is made, run
//! and reverted, not a sentence.
//!
//! # Why a canary must be executed
//!
//! A `Canary::new("…")` on a registered `Gate` is a description: it names a
//! change that would make the gate's test fail, and nothing ever makes that
//! change. A description cannot notice that its test stopped checking what
//! the gate claims: the canaries security step 9 ran by hand found a weak test
//! that a described canary would not have. So each canary here is the change
//! itself, and the runner makes it, runs the test it names, requires that test
//! to fail, and reverts it.
//!
//! # The registry
//!
//! `xtask/canaries/*.toml`, each file holding one or more entries:
//!
//! ```toml
//! [[canary]]
//! name = "g4-preauth-slot-kept"      # lower case, digits and `-`; unique
//! gate = "G4"                        # one of G1 to G12, or D3; one gate an entry
//! platform = "windows"               # optional: windows, linux, macos or unix
//! what = "a refused handshake keeps its unauthenticated slot"
//! file = "crates/engram-server/src/lib.rs"
//! old = '''
//! the text the change replaces, found exactly once in `file`
//! '''
//! new = ""                           # what replaces it
//!
//! [[canary.edit]]                    # optional further edits, in order
//! file = "…"
//! old = "…"
//! new = "…"
//!
//! [[canary.must_fail]]               # one or more; every one must fail
//! package = "engram-server"
//! test = "the_test_target"           # or `lib = true`, or `bin = "name"`
//! fn = "the_test_fn"                 # libtest's full name, run `--exact`
//! expect = "text the failure prints" # required, but of those that
//!                                    #   xtask/canaries-without-expect.txt
//!                                    #   names, a list that only shrinks
//! ignored = true                     # optional: it is #[ignore]d; run it,
//!                                    #   in a run given `--include-ignored`
//! release = true                     # optional: run it in an optimised build
//! timeout_secs = 1200                # optional; the default is an hour
//!
//! [[canary.must_fail]]
//! xtask = "hygiene"                  # a gate of this binary must fail
//! ```
//!
//! An entry's `gate` is the plan's gate whose rule its change breaks, or `D3`
//! when the change breaks a gate a Subsystem registers and none of the plan's.
//! A Subsystem's gate declares its canaries by these names: `Canary::new`
//! takes an entry's name, and `cargo xtask d3` refuses a `Canary::new` that
//! names no entry here, and a `D3` entry that no `Canary::new` names.
//!
//! Text is matched by lines. An entry is written with LF line endings and
//! matches a file checked out with CRLF, and the change keeps the file's
//! endings.
//!
//! The reader is a small TOML subset written here, because xtask takes no
//! dependencies (`xtask/Cargo.toml` says why). It reads exactly what the
//! registry uses: the three array tables above, strings in all four TOML
//! spellings, lists of strings, `true`/`false` and whole numbers. Anything else
//! is refused by name, as is a key the entry does not have: a misspelt `od =`
//! that was skipped in silence would leave an entry checking nothing.
//!
//! # What a run does
//!
//! 1. Reads and checks the registry, and refuses an entry whose `old` text is
//!    in its file zero times or several. A canary whose site has moved changes
//!    nothing, and its test passes for that reason.
//! 2. Copies the workspace, without `target/` and `.git/`, into a scratch
//!    directory with its own `CARGO_TARGET_DIR`, and builds there with
//!    `CARGO_PROFILE_DEV_DEBUG=line-tables-only` and with warnings denied,
//!    as CI builds, whatever flags the run was started with. The working
//!    tree is never edited, so an interrupted run cannot leave a mutation
//!    behind in it.
//!    A run deletes the `tree/`, `target/` and `logs/` an earlier run left in
//!    its scratch directory, so it takes only a directory that is new, empty
//!    or marked `.engram-canaries` by an earlier run, and never one inside the
//!    tree or holding it: `--scratch` naming another checkout is refused, not
//!    taken as leave to delete that checkout's build.
//! 3. Runs every named test once on the unchanged copy. A test that fails
//!    without the mutation would fail with it too, and prove nothing.
//! 4. For each canary: makes its edits in the copy, runs each test it names,
//!    restores the files byte for byte, and deletes test binaries a newer
//!    build has superseded (the disk rule every build of this tree follows).
//! 5. Deletes the copy and its target directory (unless `--keep`), and keeps
//!    each test's output under `logs/` in the scratch directory, with how
//!    long each test took, its build included, in `logs/times.tsv`: each
//!    test's line and the verdict say it too, so a run's own output sizes
//!    the lane's budgets and the per-test limit. A run never reuses what an
//!    earlier run left: it starts from a fresh copy and build.
//!
//! A canary is killed only when every test it names was seen to fail (or its
//! test binary died), with the expected text when the entry gives one. A
//! mutation that does not build, a test that did not run, a test that failed
//! for another reason and a test that ran past its time limit are not kills:
//! each is reported by name, and each fails the run.
//!
//! A full run also requires every gate G1 to G12 to have at least one entry
//! of its own: an entry names one gate, so one change and one test cannot
//! stand for several. Naming canaries on the command line runs only those,
//! without that check, and `--uncovered-ok` runs every entry and reports the
//! gates with none without failing on them.
//!
//! A run can be held to part of the registry, also without that check:
//! `--gate GATE` to the entries for a gate, `--file NAME` to those of a
//! registry file, and `--shard K/N` to shard K of N, the registry's files
//! dealt into N parts of about as many entries each, every file whole and in
//! one part (see [`select`]). The scheduled lane runs the registry as shards,
//! one job each, and checks its coverage with `--check`.
//!
//! An entry one of whose tests is `#[ignore]`d (`ignored = true`) is run only
//! by a run given `--include-ignored`; any other run names it on its summary
//! line and runs it not. The tree's ignored tests are timings and
//! measurements, which the owner keeps off the development machines
//! (2026-10-19), and a `--gate G4` or a full run there would otherwise time
//! them unasked. The scheduled lane's hosted runners are given it. Such an
//! entry still counts towards its gate's coverage, as an entry bound to
//! another platform does.
//!
//! A test that cannot try what it checks on the host it runs on — one that
//! needs a second filesystem, say — and returns rather than fail says so on
//! a line of its own beginning with [`SKIPPED`], and the entry is NOT JUDGED
//! with the line's reason, never SURVIVED: its pass proves nothing about the
//! change (ledger L-1939). The runner asks libtest for a passing test's
//! output (`--show-output`) to read it.
//!
//! A test that runs past its limit is stopped with every process under it,
//! so that a server it started does not run on into the next canary.
//! `--budget SECS` bounds the whole run: once it is spent the run stops,
//! names the test it stopped and the canaries it did not reach, and gives
//! its verdict, rather than being killed by whatever runs it with none.
//!
//! # Where it runs
//!
//! Not in `cargo xtask all`: every canary rebuilds what its change touches,
//! which takes hours for the whole registry. The scheduled CI lane runs it.
//! `all` runs the registry's static check instead (`canary-registry`): every
//! entry is well formed and names one site in its file, so a change that moves
//! a site fails the developer loop, not only the nightly lane.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, ExitStatus, Stdio};
use std::time::Duration;

use crate::GateResult;

/// Where the registry lives, relative to the workspace root.
pub(crate) const REGISTRY_DIR: &str = "xtask/canaries";

/// The structural gates of the security remediation plan (§2). A full run
/// fails unless each has at least one executed canary.
pub(crate) const GATES: [&str; 12] = [
    "G1", "G2", "G3", "G4", "G5", "G6", "G7", "G8", "G9", "G10", "G11", "G12",
];

/// The gate an entry names when its change breaks a gate a Subsystem
/// registers in its own code (`Gate::new` in its `register`) and none of
/// [`GATES`]: a store's compaction keeping what a pinned reader reaches, say.
/// The milestone's rule D3 is the one that has every subsystem declare its
/// gates with canaries, and `cargo xtask d3` requires such an entry to be
/// named by one of those canaries.
pub(crate) const SUBSYSTEM_GATE: &str = "D3";

/// The xtask gates a canary may require to fail. `canaries` and `all` are
/// not among them: the first would run the registry inside itself, and the
/// second would hide which gate the canary is for.
const XTASK_GATES: [&str; 10] = [
    "d3",
    "c-deps",
    "msrv",
    "determinism",
    "hygiene",
    "docs",
    "pinned-actions",
    "unsafe-fence",
    "capi-abi",
    "canary-registry",
];

/// The platforms an entry may be bound to (its `platform`).
const PLATFORMS: [&str; 4] = ["windows", "linux", "macos", "unix"];

/// Whether this host builds the code of an entry bound to `platform`.
fn builds_here(platform: Option<&str>) -> bool {
    match platform {
        None => true,
        Some("windows") => cfg!(windows),
        Some("linux") => cfg!(target_os = "linux"),
        Some("macos") => cfg!(target_os = "macos"),
        Some("unix") => cfg!(unix),
        Some(_) => false,
    }
}

/// How long one test may run, build included, when its entry says nothing.
/// The first test of a run builds the workspace's dependencies from nothing.
const DEFAULT_TIMEOUT_SECS: u64 = 3600;

pub(crate) const USAGE: &str = "usage: cargo xtask canaries [--check] [--keep] [--uncovered-ok] \
     [--include-ignored] [--budget SECS] [--scratch DIR] [--gate GATE]... [--file NAME]... [--shard K/N] \
     [NAME ...]";

/// The mark a run leaves in a scratch directory it makes. A run deletes the
/// `tree/`, `target/` and `logs/` in its scratch directory, and the mark is
/// what says an earlier run, not another tool or checkout, put them there.
const MARK: &str = ".engram-canaries";

// ─── The registry ───────────────────────────────────────────────────────────

/// One executed canary.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Canary {
    pub(crate) name: String,
    /// The one gate whose rule the change breaks: `G1` to `G12`, or
    /// [`SUBSYSTEM_GATE`] for a subsystem's own gate.
    pub(crate) gate: String,
    pub(crate) what: String,
    pub(crate) edits: Vec<Edit>,
    pub(crate) must_fail: Vec<Probe>,
    /// The one platform whose build compiles the code the change is in,
    /// when it is not every platform's: `windows`, `linux`, `macos` or
    /// `unix`. Run elsewhere, the change is never compiled and its test is
    /// never built, so a host of another platform names the entry and runs
    /// it not.
    pub(crate) platform: Option<String>,
    /// `xtask/canaries/<file>.toml:<line>`, where the entry starts.
    pub(crate) at: String,
}

/// One text replacement in one file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Edit {
    /// Relative to the workspace root, with `/` separators.
    pub(crate) file: String,
    pub(crate) old: String,
    pub(crate) new: String,
}

/// A test, or an xtask gate, that must fail under the canary's edits.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Probe {
    pub(crate) kind: ProbeKind,
    pub(crate) expect: Option<String>,
    pub(crate) timeout_secs: u64,
    /// Run it in an optimised build (`cargo test --release`). A gate whose
    /// margin exists only in release, as a timing floor whose debug build
    /// hides what it catches, would survive its canary in debug (L-1078).
    pub(crate) release: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum ProbeKind {
    Test {
        package: String,
        target: Target,
        func: String,
        ignored: bool,
    },
    Xtask {
        gate: String,
    },
}

/// The test target a test function lives in.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Target {
    Lib,
    Bin(String),
    Test(String),
}

impl Probe {
    /// The arguments to `cargo`, as the runner gives them.
    fn cargo_args(&self) -> Vec<String> {
        match &self.kind {
            ProbeKind::Test {
                package,
                target,
                func,
                ignored,
            } => {
                let mut a: Vec<String> = vec!["test".into(), "-p".into(), package.clone()];
                if self.release {
                    a.push("--release".into());
                }
                match target {
                    Target::Lib => a.push("--lib".into()),
                    Target::Bin(b) => a.extend(["--bin".into(), b.clone()]),
                    Target::Test(t) => a.extend(["--test".into(), t.clone()]),
                }
                a.extend(["--".into(), func.clone(), "--exact".into()]);
                if *ignored {
                    a.push("--include-ignored".into());
                }
                a
            }
            // Not the `cargo xtask` alias: the copy's own alias would do, but
            // naming the package says what is run without reading a config.
            ProbeKind::Xtask { gate } => vec![
                "run".into(),
                "--quiet".into(),
                "--package".into(),
                "xtask".into(),
                "--".into(),
                gate.clone(),
            ],
        }
    }

    /// Its test's `fn`, or `xtask` and the gate: with its canary's name, what
    /// [`WITHOUT_EXPECT`] calls it by.
    fn named(&self) -> String {
        match &self.kind {
            ProbeKind::Test { func, .. } => func.clone(),
            ProbeKind::Xtask { gate } => format!("xtask {gate}"),
        }
    }

    /// The command a reader runs to see the same result.
    fn describe(&self) -> String {
        match &self.kind {
            ProbeKind::Xtask { gate } => format!("`cargo xtask {gate}`"),
            ProbeKind::Test { .. } => format!("`cargo {}`", self.cargo_args().join(" ")),
        }
    }
}

/// An entry the registry refuses, or a canary the run did not kill.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Refusal {
    pub(crate) at: String,
    /// The canary's name, or empty when the refusal is not about one.
    pub(crate) canary: String,
    pub(crate) why: String,
}

impl fmt::Display for Refusal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.canary.is_empty() {
            write!(f, "{}: {}", self.at, self.why)
        } else {
            write!(f, "{}: canary `{}`: {}", self.at, self.canary, self.why)
        }
    }
}

fn refusal(at: &str, canary: &str, why: impl Into<String>) -> Refusal {
    Refusal {
        at: at.to_string(),
        canary: canary.to_string(),
        why: why.into(),
    }
}

/// The registry as read from disk.
#[derive(Debug, Default)]
pub(crate) struct Registry {
    pub(crate) canaries: Vec<Canary>,
    /// How many registry files were read.
    pub(crate) files: usize,
}

/// Reads every `*.toml` under [`REGISTRY_DIR`]. Entries that are refused are
/// left out of the registry and named in the refusals.
pub(crate) fn load(root: &Path) -> (Registry, Vec<Refusal>) {
    let dir = root.join(REGISTRY_DIR);
    let mut refused = Vec::new();
    let mut registry = Registry::default();
    let Ok(entries) = fs::read_dir(&dir) else {
        refused.push(refusal(
            REGISTRY_DIR,
            "",
            "the registry directory is missing, so no canary is registered",
        ));
        return (registry, refused);
    };
    let mut paths: Vec<PathBuf> = entries.flatten().map(|e| e.path()).collect();
    paths.sort();
    for path in paths {
        let file_name = path.file_name().and_then(|n| n.to_str()).unwrap_or("?");
        let rel = format!("{REGISTRY_DIR}/{file_name}");
        // Anything else in the directory is refused rather than skipped: a
        // file named `.tml` by mistake would otherwise hold entries nothing
        // reads, and the run would pass without them.
        if !path.is_file() || path.extension().and_then(|e| e.to_str()) != Some("toml") {
            refused.push(refusal(
                &rel,
                "",
                "not a registry file: the registry reads `*.toml` files only, so this one \
                 would be skipped in silence",
            ));
            continue;
        }
        registry.files += 1;
        let text = match fs::read_to_string(&path) {
            Ok(t) => t,
            Err(e) => {
                refused.push(refusal(&rel, "", format!("unreadable: {e}")));
                continue;
            }
        };
        match parse(&text) {
            Ok(tables) => {
                let (found, why) = canaries_of(&rel, tables);
                registry.canaries.extend(found);
                refused.extend(why);
            }
            Err(e) => refused.push(refusal(&rel, "", e)),
        }
    }
    let mut seen: BTreeMap<String, String> = BTreeMap::new();
    let mut unique = Vec::new();
    for c in std::mem::take(&mut registry.canaries) {
        if let Some(first) = seen.get(&c.name) {
            refused.push(refusal(
                &c.at,
                &c.name,
                format!("the name is taken by the entry at {first}"),
            ));
            continue;
        }
        seen.insert(c.name.clone(), c.at.clone());
        unique.push(c);
    }
    registry.canaries = unique;
    (registry, refused)
}

/// The tests whose entries have no `expect` yet, relative to the root: one a
/// line, by the canary's name and [`Probe::named`].
const WITHOUT_EXPECT: &str = "xtask/canaries-without-expect.txt";

/// How many [`WITHOUT_EXPECT`] names. It goes down with the list and never up.
const WITHOUT_EXPECT_MOST: usize = 291;

/// What is wrong with the entries that do not say what their test's failure
/// prints: one that `list`, the text of [`WITHOUT_EXPECT`], does not name; and
/// a line of it that names none, or that another has said, or past the most.
fn unsaid(canaries: &[Canary], list: &str) -> Vec<String> {
    let mut findings = Vec::new();
    let mut listed: BTreeMap<&str, usize> = BTreeMap::new();
    for (k, line) in list.lines().map(str::trim).enumerate() {
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if let Some(first) = listed.insert(line, k + 1) {
            findings.push(format!("{WITHOUT_EXPECT}:{}: `{line}` is on line {first} already", k + 1));
        }
    }
    let names = listed.len();
    if names > WITHOUT_EXPECT_MOST {
        findings.push(format!(
            "{WITHOUT_EXPECT}: it names {names} tests, and at most {WITHOUT_EXPECT_MOST} were without an `expect` when \
             the rule came: give the new entry its `expect`, and no line"
        ));
    }
    for c in canaries {
        for p in c.must_fail.iter().filter(|p| p.expect.is_none()) {
            let named = format!("{} {}", c.name, p.named());
            if listed.remove(named.as_str()).is_none() {
                findings.push(format!(
                    "{}: canary `{}`: {} must fail and nothing says how: without an `expect`, the text the failure \
                     prints, any failure of it is taken for the one the change makes",
                    c.at,
                    c.name,
                    p.describe()
                ));
            }
        }
    }
    findings.extend(listed.into_iter().map(|(line, at)| {
        format!(
            "{WITHOUT_EXPECT}:{at}: `{line}` names no entry without an `expect`: take the line out, and one off \
             WITHOUT_EXPECT_MOST"
        )
    }));
    findings
}

/// The edits of `canary`, applied in order to the files `read` returns: each
/// changed file's new text. Refused when an edit's `old` text is in its file
/// zero times or more than once.
fn mutate(
    canary: &Canary,
    read: &dyn Fn(&str) -> Option<String>,
) -> Result<Vec<(String, String)>, Refusal> {
    let mut changed: Vec<(String, String)> = Vec::new();
    for edit in &canary.edits {
        let known = changed.iter().position(|(f, _)| *f == edit.file);
        let text = match known {
            Some(k) => changed[k].1.clone(),
            None => read(&edit.file).ok_or_else(|| {
                refusal(
                    &canary.at,
                    &canary.name,
                    format!("`{}` is not a readable file in the tree", edit.file),
                )
            })?,
        };
        let (found, old, new) = spelled(&text, &edit.old, &edit.new);
        if found != 1 {
            let why = if found == 0 {
                format!(
                    "its `old` text is not in `{}`: the code it changes has moved or changed, \
                     so the entry names no site, and its test would pass for that reason",
                    edit.file
                )
            } else {
                format!(
                    "its `old` text is in `{}` {found} times: give it the lines around it, so \
                     that it names one site",
                    edit.file
                )
            };
            return Err(refusal(&canary.at, &canary.name, why));
        }
        let text = text.replacen(&old, &new, 1);
        match known {
            Some(k) => changed[k].1 = text,
            None => changed.push((edit.file.clone(), text)),
        }
    }
    Ok(changed)
}

/// How often `old` is in `text`, with `old` and `new` spelled in `text`'s
/// line endings. An entry is written with LF, and a file checked out with
/// CRLF holds the same lines with CRLF; the change keeps them CRLF.
fn spelled(text: &str, old: &str, new: &str) -> (usize, String, String) {
    let crlf = text.contains("\r\n");
    let spell = |s: &str| {
        let lf = s.replace("\r\n", "\n");
        if crlf { lf.replace('\n', "\r\n") } else { lf }
    };
    let (old, new) = (spell(old), spell(new));
    (text.matches(old.as_str()).count(), old, new)
}

/// Every canary whose edits do not each name exactly one site.
pub(crate) fn sites(canaries: &[Canary], read: &dyn Fn(&str) -> Option<String>) -> Vec<Refusal> {
    canaries
        .iter()
        .filter_map(|c| mutate(c, read).err())
        .collect()
}

/// The gates G1 to G12 that no canary names.
pub(crate) fn uncovered(canaries: &[Canary]) -> Vec<&'static str> {
    GATES
        .iter()
        .copied()
        .filter(|g| !canaries.iter().any(|c| c.gate == *g))
        .collect()
}

// ─── The registry's TOML ────────────────────────────────────────────────────

/// A value as the registry writes one.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Value {
    Str(String),
    Bool(bool),
    Int(u64),
    List(Vec<String>),
}

impl Value {
    fn kind(&self) -> &'static str {
        match self {
            Value::Str(_) => "a string",
            Value::Bool(_) => "true or false",
            Value::Int(_) => "a whole number",
            Value::List(_) => "a list of strings",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Header {
    Canary,
    Edit,
    MustFail,
}

/// One `[[…]]` table and its keys, each with the line it is on.
#[derive(Debug)]
struct Table {
    header: Header,
    line: usize,
    keys: Vec<(String, Value, usize)>,
}

struct Reader {
    c: Vec<char>,
    i: usize,
    line: usize,
}

impl Reader {
    fn peek(&self) -> Option<char> {
        self.c.get(self.i).copied()
    }

    fn at(&self, s: &str) -> bool {
        s.chars()
            .enumerate()
            .all(|(k, ch)| self.c.get(self.i + k) == Some(&ch))
    }

    fn bump(&mut self) -> Option<char> {
        let ch = self.peek()?;
        self.i += 1;
        if ch == '\n' {
            self.line += 1;
        }
        Some(ch)
    }

    fn skip_blanks(&mut self) {
        while matches!(self.peek(), Some(' ' | '\t')) {
            self.i += 1;
        }
    }

    fn skip_comment(&mut self) {
        if self.peek() == Some('#') {
            while !matches!(self.peek(), None | Some('\n')) {
                self.i += 1;
            }
        }
    }

    /// Blanks, comments and line ends, as a list may hold between items.
    fn skip_space(&mut self) {
        loop {
            self.skip_blanks();
            self.skip_comment();
            if self.peek() == Some('\n') {
                self.bump();
            } else {
                return;
            }
        }
    }

    /// Blanks, an optional comment, then the end of the line or the file.
    fn end_of_line(&mut self) -> Result<(), String> {
        self.skip_blanks();
        self.skip_comment();
        match self.peek() {
            None => Ok(()),
            Some('\n') => {
                self.bump();
                Ok(())
            }
            Some(ch) => self.err(format!(
                "`{ch}` after a complete value: one key, or one table, per line"
            )),
        }
    }

    fn err<T>(&self, why: impl fmt::Display) -> Result<T, String> {
        Err(format!("line {}: {why}", self.line))
    }
}

/// The registry file's tables, or the first thing in it this reader refuses.
fn parse(text: &str) -> Result<Vec<Table>, String> {
    let text = text.replace("\r\n", "\n");
    let mut r = Reader {
        c: text.chars().collect(),
        i: 0,
        line: 1,
    };
    let mut tables: Vec<Table> = Vec::new();
    loop {
        r.skip_blanks();
        match r.peek() {
            None => return Ok(tables),
            Some('\n') => {
                r.bump();
            }
            Some('#') => r.skip_comment(),
            Some('[') => {
                let line = r.line;
                if !r.at("[[") {
                    return r.err(
                        "the registry's tables are array tables: `[[canary]]`, \
                         `[[canary.edit]]` and `[[canary.must_fail]]`",
                    );
                }
                r.i += 2;
                let mut name = String::new();
                while !r.at("]]") {
                    match r.peek() {
                        None | Some('\n') => return r.err("a `[[` with no `]]` on its line"),
                        Some(ch) => {
                            name.push(ch);
                            r.i += 1;
                        }
                    }
                }
                r.i += 2;
                let header = match name.trim() {
                    "canary" => Header::Canary,
                    "canary.edit" => Header::Edit,
                    "canary.must_fail" => Header::MustFail,
                    other => {
                        return r.err(format!(
                            "`[[{other}]]` is not a table the registry has: `[[canary]]`, \
                             `[[canary.edit]]` or `[[canary.must_fail]]`"
                        ));
                    }
                };
                r.end_of_line()?;
                tables.push(Table {
                    header,
                    line,
                    keys: Vec::new(),
                });
            }
            Some(first) => {
                let line = r.line;
                let mut key = String::new();
                while let Some(ch) = r
                    .peek()
                    .filter(|c| c.is_ascii_alphanumeric() || *c == '_' || *c == '-')
                {
                    key.push(ch);
                    r.i += 1;
                }
                if key.is_empty() {
                    return r.err(format!(
                        "`{first}` cannot start a key: keys here are bare words"
                    ));
                }
                r.skip_blanks();
                if r.peek() != Some('=') {
                    return r.err(format!("`{key}` is not followed by `=`"));
                }
                r.i += 1;
                r.skip_blanks();
                let value = value(&mut r, &key)?;
                r.end_of_line()?;
                let Some(table) = tables.last_mut() else {
                    return Err(format!(
                        "line {line}: `{key}` comes before any table; an entry starts with \
                         `[[canary]]`"
                    ));
                };
                if table.keys.iter().any(|(k, ..)| *k == key) {
                    return Err(format!("line {line}: `{key}` is set twice in one table"));
                }
                table.keys.push((key, value, line));
            }
        }
    }
}

fn value(r: &mut Reader, key: &str) -> Result<Value, String> {
    if r.at("'''") {
        r.i += 3;
        return multi_line(r, '\'').map(Value::Str);
    }
    if r.at("\"\"\"") {
        r.i += 3;
        return multi_line(r, '"').map(Value::Str);
    }
    match r.peek() {
        Some('\'' | '"') => one_line(r).map(Value::Str),
        Some('[') => {
            r.i += 1;
            list(r)
        }
        _ => {
            let mut word = String::new();
            while let Some(ch) = r.peek().filter(|c| c.is_ascii_alphanumeric() || *c == '_') {
                word.push(ch);
                r.i += 1;
            }
            match word.as_str() {
                "true" => Ok(Value::Bool(true)),
                "false" => Ok(Value::Bool(false)),
                w if !w.is_empty() && w.bytes().all(|b| b.is_ascii_digit()) => match w.parse() {
                    Ok(n) => Ok(Value::Int(n)),
                    Err(_) => r.err(format!("`{key}`'s number is too large")),
                },
                _ => r.err(format!(
                    "`{key}` has a value this reader does not take: a string, a list of \
                     strings, true or false, or a whole number"
                )),
            }
        }
    }
}

/// A basic (`"…"`) or literal (`'…'`) string on one line.
fn one_line(r: &mut Reader) -> Result<String, String> {
    let quote = r.bump().unwrap_or('"');
    let mut s = String::new();
    loop {
        match r.peek() {
            None | Some('\n') => {
                return r.err("a string that does not end on its line (use `'''` for lines)");
            }
            Some(ch) if ch == quote => {
                r.i += 1;
                return Ok(s);
            }
            Some('\\') if quote == '"' => {
                r.i += 1;
                s.push(escape(r)?);
            }
            Some(ch) => {
                s.push(ch);
                r.i += 1;
            }
        }
    }
}

/// A multi-line string after its opening `'''` or `"""`. A line end right
/// after the opening is not part of the string, as TOML says.
fn multi_line(r: &mut Reader, quote: char) -> Result<String, String> {
    let close: String = [quote; 3].iter().collect();
    if r.peek() == Some('\n') {
        r.bump();
    }
    let mut s = String::new();
    loop {
        if r.at(&close) {
            // Up to two quotes may end the string itself: `''''` closes a
            // string that ends in one quote.
            let mut run = 0;
            while r.c.get(r.i + run) == Some(&quote) {
                run += 1;
            }
            if run > 5 {
                return r.err("more than five quotes in a row end no string");
            }
            s.extend(std::iter::repeat_n(quote, run - 3));
            r.i += run;
            return Ok(s);
        }
        match r.peek() {
            None => return r.err(format!("a `{close}` string with no end")),
            Some('\\') if quote == '"' => {
                r.i += 1;
                // A backslash that ends its line joins the next one: it, the
                // line end and the blanks that follow are not in the string.
                let mut k = r.i;
                while matches!(r.c.get(k), Some(' ' | '\t')) {
                    k += 1;
                }
                if r.c.get(k) == Some(&'\n') {
                    r.i = k;
                    while matches!(r.peek(), Some(' ' | '\t' | '\n')) {
                        r.bump();
                    }
                } else {
                    s.push(escape(r)?);
                }
            }
            Some(_) => {
                if let Some(ch) = r.bump() {
                    s.push(ch);
                }
            }
        }
    }
}

/// The character a basic string's escape after its `\` stands for.
fn escape(r: &mut Reader) -> Result<char, String> {
    let Some(ch) = r.peek() else {
        return r.err("a `\\` at the end of the file");
    };
    r.i += 1;
    let hex = |r: &mut Reader, n: usize| -> Result<char, String> {
        let digits: String = r.c.iter().skip(r.i).take(n).collect();
        r.i += n;
        u32::from_str_radix(&digits, 16)
            .ok()
            .filter(|_| digits.len() == n)
            .and_then(char::from_u32)
            .map_or_else(|| r.err(format!("`{digits}` is not a Unicode scalar")), Ok)
    };
    Ok(match ch {
        'b' => '\u{8}',
        't' => '\t',
        'n' => '\n',
        'f' => '\u{c}',
        'r' => '\r',
        '"' => '"',
        '\\' => '\\',
        'u' => hex(r, 4)?,
        'U' => hex(r, 8)?,
        other => return r.err(format!("`\\{other}` is not an escape TOML has")),
    })
}

/// A list of strings, after its `[`.
fn list(r: &mut Reader) -> Result<Value, String> {
    let mut items = Vec::new();
    loop {
        r.skip_space();
        match r.peek() {
            Some(']') => {
                r.i += 1;
                return Ok(Value::List(items));
            }
            Some('\'' | '"') => items.push(one_line(r)?),
            _ => return r.err("a list here holds strings only"),
        }
        r.skip_space();
        match r.peek() {
            Some(',') => r.i += 1,
            Some(']') => {}
            _ => return r.err("list items are separated by `,`"),
        }
    }
}

// ─── From tables to entries ─────────────────────────────────────────────────

/// One table's keys, taken one by one; what is left over is refused.
struct Fields {
    keys: BTreeMap<String, (Value, usize)>,
    at: String,
    canary: String,
    refused: Vec<Refusal>,
}

impl Fields {
    fn new(rel: &str, canary: &str, table: Table) -> Fields {
        Fields {
            at: format!("{rel}:{}", table.line),
            canary: canary.to_string(),
            keys: table
                .keys
                .into_iter()
                .map(|(k, v, line)| (k, (v, line)))
                .collect(),
            refused: Vec::new(),
        }
    }

    fn refuse(&mut self, why: impl Into<String>) {
        self.refused.push(refusal(&self.at, &self.canary, why));
    }

    fn take(&mut self, key: &str) -> Option<Value> {
        self.keys.remove(key).map(|(v, _)| v)
    }

    fn string(&mut self, key: &str) -> Option<String> {
        match self.take(key)? {
            Value::Str(s) => Some(s),
            other => {
                self.refuse(format!("`{key}` is {}, not a string", other.kind()));
                None
            }
        }
    }

    fn required(&mut self, key: &str) -> Option<String> {
        let s = self.string(key);
        if s.is_none() && !self.refused.iter().any(|r| r.why.starts_with(&format!("`{key}`"))) {
            self.refuse(format!("`{key}` is required"));
        }
        s
    }

    fn flag(&mut self, key: &str) -> Option<bool> {
        match self.take(key)? {
            Value::Bool(b) => Some(b),
            other => {
                self.refuse(format!("`{key}` is {}, not true or false", other.kind()));
                None
            }
        }
    }

    fn number(&mut self, key: &str) -> Option<u64> {
        match self.take(key)? {
            Value::Int(n) => Some(n),
            other => {
                self.refuse(format!("`{key}` is {}, not a whole number", other.kind()));
                None
            }
        }
    }

    /// Every key nobody took is one the entry does not have.
    fn finish(mut self) -> Vec<Refusal> {
        let left: Vec<(String, usize)> = self
            .keys
            .iter()
            .map(|(k, (_, line))| (k.clone(), *line))
            .collect();
        for (key, line) in left {
            self.refuse(format!(
                "`{key}` (line {line}) is not a key this table has, so it would be ignored"
            ));
        }
        self.refused
    }
}

fn valid_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 80
        && !name.starts_with('-')
        && name
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
}

/// A path relative to the root, spelled with `/`, that stays inside it.
fn valid_file(file: &str) -> bool {
    !file.is_empty()
        && !file.contains('\\')
        && !file.contains(':')
        && !file.starts_with('/')
        && file.split('/').all(|p| !p.is_empty() && p != "." && p != "..")
}

/// The tables of one registry file, as entries. An entry with anything wrong
/// is left out and every fault in it is refused.
fn canaries_of(rel: &str, tables: Vec<Table>) -> (Vec<Canary>, Vec<Refusal>) {
    let mut groups: Vec<(Table, Vec<Table>)> = Vec::new();
    let mut refused = Vec::new();
    for t in tables {
        match t.header {
            Header::Canary => groups.push((t, Vec::new())),
            _ => match groups.last_mut() {
                Some((_, subs)) => subs.push(t),
                None => refused.push(refusal(
                    &format!("{rel}:{}", t.line),
                    "",
                    "a `[[canary.edit]]` or `[[canary.must_fail]]` before any `[[canary]]`",
                )),
            },
        }
    }
    let mut out = Vec::new();
    for (head, subs) in groups {
        let at = format!("{rel}:{}", head.line);
        let name = head
            .keys
            .iter()
            .find(|(k, ..)| k == "name")
            .and_then(|(_, v, _)| match v {
                Value::Str(s) => Some(s.clone()),
                _ => None,
            })
            .unwrap_or_default();
        let mut problems = Vec::new();
        let mut f = Fields::new(rel, &name, head);
        let named = f.required("name");
        if let Some(n) = &named {
            if !valid_name(n) {
                f.refuse(
                    "a name is lower-case letters, digits and `-`, at most 80, so that a gate's \
                     declaration can name the entry",
                );
            }
        }
        // One gate an entry. The every-gate check counts entries, and one
        // entry listing several gates would cover them all with one change
        // and one test.
        let gate = match f.take("gate") {
            Some(Value::Str(g)) => {
                if !GATES.contains(&g.as_str()) && g != SUBSYSTEM_GATE {
                    f.refuse(format!(
                        "`{g}` is not a gate: the gates are {}, and {SUBSYSTEM_GATE} for a subsystem's own",
                        GATES.join(", ")
                    ));
                }
                g
            }
            Some(Value::List(l)) => {
                f.refuse(format!(
                    "`gate` is a list ({}): an entry proves one gate, so that each gate is \
                     covered by a change and a test of its own; write one entry per gate",
                    l.join(", ")
                ));
                String::new()
            }
            Some(other) => {
                f.refuse(format!("`gate` is {}, not a string", other.kind()));
                String::new()
            }
            None => {
                f.refuse(format!("`gate` is required: one of {}, or {SUBSYSTEM_GATE}", GATES.join(", ")));
                String::new()
            }
        };
        let what = f.required("what").unwrap_or_default();
        if !what.is_empty() && what.trim().is_empty() {
            f.refuse("`what` says nothing about what the change breaks");
        }
        let platform = f.string("platform");
        if let Some(p) = &platform {
            if !PLATFORMS.contains(&p.as_str()) {
                f.refuse(format!("`{p}` is not a platform: the platforms are {}", PLATFORMS.join(", ")));
            }
        }
        let mut edits = Vec::new();
        let (file, old, new) = (f.string("file"), f.string("old"), f.string("new"));
        match (file, old, new) {
            (None, None, None) => {}
            (Some(file), Some(old), Some(new)) => edits.push(Edit { file, old, new }),
            _ => f.refuse("`file`, `old` and `new` go together: give all three or none"),
        }
        problems.extend(f.finish());

        let mut must_fail = Vec::new();
        for sub in subs {
            let header = sub.header;
            let mut s = Fields::new(rel, &name, sub);
            match header {
                Header::Edit => {
                    let (file, old, new) =
                        (s.required("file"), s.required("old"), s.required("new"));
                    if let (Some(file), Some(old), Some(new)) = (file, old, new) {
                        edits.push(Edit { file, old, new });
                    }
                }
                _ => {
                    if let Some(p) = probe(&mut s) {
                        must_fail.push(p);
                    }
                }
            }
            problems.extend(s.finish());
        }

        for e in &edits {
            if !valid_file(&e.file) {
                problems.push(refusal(
                    &at,
                    &name,
                    format!(
                        "`{}` is not a path inside the tree: relative, with `/`, no `.` or `..`",
                        e.file
                    ),
                ));
            }
            if e.old.is_empty() {
                problems.push(refusal(&at, &name, "an edit's `old` text is empty"));
            }
            if e.old == e.new {
                problems.push(refusal(&at, &name, "an edit's `new` text is its `old` text"));
            }
        }
        if edits.is_empty() {
            problems.push(refusal(
                &at,
                &name,
                "it changes nothing: give `file`, `old` and `new`, or a `[[canary.edit]]`",
            ));
        }
        if must_fail.is_empty() {
            problems.push(refusal(
                &at,
                &name,
                "it names no test: give a `[[canary.must_fail]]`",
            ));
        }
        if problems.is_empty() {
            out.push(Canary {
                name,
                gate,
                what,
                edits,
                must_fail,
                platform,
                at,
            });
        } else {
            refused.extend(problems);
        }
    }
    (out, refused)
}

/// A `[[canary.must_fail]]` table as a probe.
fn probe(s: &mut Fields) -> Option<Probe> {
    let package = s.string("package");
    let test = s.string("test");
    let lib = s.flag("lib");
    let bin = s.string("bin");
    let xtask = s.string("xtask");
    let func = s.string("fn");
    let expect = s.string("expect");
    let ignored = s.flag("ignored");
    let release = s.flag("release");
    let timeout_secs = s.number("timeout_secs");
    let named = [test.is_some(), lib.is_some(), bin.is_some(), xtask.is_some()]
        .iter()
        .filter(|b| **b)
        .count();
    if named != 1 {
        s.refuse("a `[[canary.must_fail]]` names exactly one of `test`, `lib`, `bin` or `xtask`");
        return None;
    }
    if lib == Some(false) {
        s.refuse("`lib = false` names no target: leave it out and name `test` or `bin`");
        return None;
    }
    if expect.as_deref() == Some("") {
        s.refuse("`expect` is empty, which every output contains");
        return None;
    }
    if timeout_secs == Some(0) {
        s.refuse("`timeout_secs` is zero");
        return None;
    }
    let kind = if let Some(gate) = xtask {
        if package.is_some() || func.is_some() || ignored.is_some() || release.is_some() {
            s.refuse("an xtask gate takes no `package`, `fn`, `ignored` or `release`");
            return None;
        }
        if !XTASK_GATES.contains(&gate.as_str()) {
            s.refuse(format!(
                "`{gate}` is not an xtask gate a canary can require: {}",
                XTASK_GATES.join(", ")
            ));
            return None;
        }
        ProbeKind::Xtask { gate }
    } else {
        let (Some(package), Some(func)) = (package, func) else {
            s.refuse("a test names its `package` and its `fn`");
            return None;
        };
        let target = match (test, bin) {
            (Some(t), _) => Target::Test(t),
            (_, Some(b)) => Target::Bin(b),
            _ => Target::Lib,
        };
        ProbeKind::Test {
            package,
            target,
            func,
            ignored: ignored.unwrap_or(false),
        }
    };
    Some(Probe {
        kind,
        expect,
        timeout_secs: timeout_secs.unwrap_or(DEFAULT_TIMEOUT_SECS),
        release: release.unwrap_or(false),
    })
}

// ─── Judging one test's output ──────────────────────────────────────────────

/// What one run of a test, or of an xtask gate, came to.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Judgement {
    /// It ran and passed.
    Passed,
    /// It ran and failed; the lines that say why.
    Failed(Vec<String>),
    /// Its test binary died before reporting the test's result.
    Crashed(Vec<String>),
    /// It failed, but its output lacks the text the entry expects.
    FailedOtherwise(Vec<String>),
    /// The tree did not build, so nothing ran.
    NotBuilt(Vec<String>),
    /// The named test did not run, and why.
    NotRun(String),
    /// It ran past its time limit (seconds) and was stopped.
    TimedOut(u64),
    /// The run's budget (seconds) ran out before it finished.
    OverBudget(u64),
}

impl Judgement {
    fn lines(&self) -> &[String] {
        match self {
            Judgement::Failed(l)
            | Judgement::Crashed(l)
            | Judgement::FailedOtherwise(l)
            | Judgement::NotBuilt(l) => l,
            _ => &[],
        }
    }

    fn describe(&self) -> String {
        let first = self.lines().first().cloned().unwrap_or_default();
        match self {
            Judgement::Passed => "it passed".into(),
            Judgement::Failed(_) => format!("it failed: {first}"),
            Judgement::Crashed(_) => format!("its test binary died: {first}"),
            Judgement::FailedOtherwise(_) => format!(
                "it failed, but not with the text the entry expects, so not for the reason \
                 the canary is about: {first}"
            ),
            Judgement::NotBuilt(_) => format!(
                "the tree does not build, so no test judged the change: {first}"
            ),
            Judgement::NotRun(why) => why.clone(),
            Judgement::TimedOut(s) => format!(
                "it ran past {s} s and was stopped: a test that hangs names nothing it caught"
            ),
            Judgement::OverBudget(s) => format!(
                "the run's budget of {s} s ran out before it finished, and it was stopped"
            ),
        }
    }
}

/// Whether a judgement under a canary's change counts as the test catching it.
fn kills(j: &Judgement) -> bool {
    matches!(j, Judgement::Failed(_) | Judgement::Crashed(_))
}

/// What `output` (a probe's stdout and stderr, as one) says about the probe.
/// What a test prints, at the start of a line of its own, when it returns
/// without trying what it checks on this host, followed by why: a canary
/// whose test printed it is NOT JUDGED, not SURVIVED (ledger L-1939).
pub(crate) const SKIPPED: &str = "canary: not judged: ";

fn judge(probe: &Probe, output: &str, exited_ok: bool) -> Judgement {
    let has = |line: &str| output.lines().any(|l| l.trim_end() == line);
    let errors = || -> Vec<String> {
        output
            .lines()
            .filter(|l| l.starts_with("error"))
            .take(4)
            .map(str::to_string)
            .collect()
    };
    let built = !(output.contains("error: could not compile")
        || output.lines().any(|l| l.starts_with("error[E")));
    // The expected text is looked for in what the test (or the gate) printed,
    // not in everything cargo did: a compiler warning quoting the assertion's
    // source line would otherwise hold it whatever the test did.
    let expected = |region: &str, lines: Vec<String>, crashed: bool| match &probe.expect {
        Some(e) if !region.contains(e.as_str()) => Judgement::FailedOtherwise(lines),
        _ if crashed => Judgement::Crashed(lines),
        _ => Judgement::Failed(lines),
    };
    match &probe.kind {
        ProbeKind::Test { func, .. } => {
            let ran = output.find("running 1 test").map_or("", |k| &output[k..]);
            if has(&format!("test {func} ... FAILED")) {
                return expected(ran, failure_lines(output, func), false);
            }
            if has(&format!("test {func} ... ok")) {
                // A pass that tried nothing judges nothing.
                if let Some(why) = output.lines().find_map(|l| l.trim_start().strip_prefix(SKIPPED)) {
                    return Judgement::NotRun(format!("it skipped: {}", why.trim_end()));
                }
                return Judgement::Passed;
            }
            if has(&format!("test {func} ... ignored")) {
                return Judgement::NotRun(
                    "it is #[ignore]d and was not run: set `ignored = true` to run it".into(),
                );
            }
            if !built {
                return Judgement::NotBuilt(errors());
            }
            if !exited_ok && output.lines().any(|l| l.trim_end() == "running 1 test") {
                let died: Vec<String> = output
                    .lines()
                    .filter(|l| {
                        l.contains("process didn't exit successfully") || l.contains("panicked at")
                    })
                    .take(3)
                    .map(str::to_string)
                    .collect();
                return expected(ran, died, true);
            }
            Judgement::NotRun(format!(
                "no `test {func} ...` line: the package, target or fn names no test that ran"
            ))
        }
        ProbeKind::Xtask { gate } => {
            let gate_line = |mark: &str, l: &str| {
                l.strip_prefix(mark)
                    .and_then(|rest| rest.strip_prefix(' '))
                    .is_some_and(|rest| rest.split_whitespace().next() == Some(gate.as_str()))
            };
            let lines: Vec<&str> = output.lines().collect();
            if let Some(k) = lines.iter().position(|l| gate_line("[FAIL]", l)) {
                let why: Vec<String> = lines[k + 1..]
                    .iter()
                    .take_while(|l| l.starts_with("       "))
                    .take(4)
                    .map(|l| l.trim().to_string())
                    .collect();
                return expected(&lines[k..].join("\n"), why, false);
            }
            if lines.iter().any(|l| gate_line("[PASS]", l)) {
                return Judgement::Passed;
            }
            if !built {
                return Judgement::NotBuilt(errors());
            }
            Judgement::NotRun(format!("the gate printed no `[PASS] {gate}` or `[FAIL] {gate}` line"))
        }
    }
}

/// The lines libtest prints under a failed test's `---- <name> stdout ----`,
/// from its panic on: what the test printed before it failed comes first in
/// that block, and says nothing about why. The panic is the test's own
/// thread's, which libtest names after the test (`thread '<name>' (<id>)
/// panicked at`): a test that runs the runner on a fixture prints the
/// fixture's panics before its own (ledger L-1753). A test whose own thread
/// printed none — one another thread of it failed — is read from the first.
fn failure_lines(output: &str, func: &str) -> Vec<String> {
    let header = format!("---- {func} stdout ----");
    let block: Vec<&str> = output
        .lines()
        .skip_while(|l| l.trim_end() != header)
        .skip(1)
        .take_while(|l| !l.starts_with("---- ") && l.trim_end() != "failures:")
        .filter(|l| !l.trim().is_empty() && !l.starts_with("note: run with `RUST_BACKTRACE"))
        .collect();
    let own = format!("thread '{func}'");
    let from = block
        .iter()
        .position(|l| l.starts_with(&own) && l.contains("panicked at"))
        .or_else(|| block.iter().position(|l| l.contains("panicked at")))
        .unwrap_or(0);
    block[from..]
        .iter()
        .take(8)
        .map(|l| l.trim_end().to_string())
        .collect()
}

// ─── One canary, and the run ────────────────────────────────────────────────

/// What a canary came to.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Outcome {
    /// Every test it names failed; the decisive lines.
    Killed(Vec<String>),
    /// This test still passes with the change in place.
    Survived(String),
    /// No test judged the change, and why.
    NotJudged(String),
    /// A test it names does not pass without the change, so its failure with
    /// it proves nothing.
    Unsound(String),
}

/// A canary's outcome from the judgement of each test it names: killed only
/// when every one of them caught the change.
fn outcome(judged: &[(&Probe, Judgement)]) -> Outcome {
    if judged.is_empty() {
        return Outcome::NotJudged("it names no test".into());
    }
    let mut decisive = Vec::new();
    for (p, j) in judged {
        if kills(j) {
            decisive.extend(j.lines().iter().take(4).map(|l| format!("{}: {l}", p.describe())));
            continue;
        }
        return match j {
            Judgement::Passed => Outcome::Survived(p.describe()),
            other => Outcome::NotJudged(format!("{}: {}", p.describe(), other.describe())),
        };
    }
    Outcome::Killed(decisive)
}

/// The run's findings: every canary that was not killed, by name.
fn verdict(outcomes: &[(&Canary, Outcome)]) -> Vec<String> {
    outcomes
        .iter()
        .filter(|(_, o)| !matches!(o, Outcome::Killed(_)))
        .map(|(c, o)| {
            let why = match o {
                Outcome::Survived(test) => format!(
                    "its test still passes with the change in place: {test}. Either the test \
                     no longer checks what {} claims, or the entry names the wrong test",
                    c.gate
                ),
                Outcome::NotJudged(why) => format!("no test judged the change: {why}"),
                Outcome::Unsound(why) => why.clone(),
                Outcome::Killed(_) => String::new(),
            };
            refusal(&c.at, &c.name, why).to_string()
        })
        .collect()
}

/// The command line of `cargo xtask canaries`.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub(crate) struct Options {
    /// Check the registry and run nothing.
    pub(crate) check_only: bool,
    /// Keep the copy and its target directory after the run, to look at.
    /// The next run starts from a fresh copy and a fresh build all the same.
    pub(crate) keep: bool,
    /// Where the copy, its target directory and the logs go.
    pub(crate) scratch: Option<PathBuf>,
    /// Run only these canaries (and skip the every-gate check).
    pub(crate) names: Vec<String>,
    /// Run every canary, and report the gates that have none rather than
    /// failing on them, so that a surviving canary is not hidden behind a
    /// gap in the registry that fails every run anyway.
    pub(crate) uncovered_ok: bool,
    /// The whole run's time, in seconds: once it is spent the run stops and
    /// gives its verdict.
    pub(crate) budget_secs: Option<u64>,
    /// Run only the entries for these gates, `G1` to `G12` or
    /// [`SUBSYSTEM_GATE`] (and skip the every-gate check).
    pub(crate) gates: Vec<String>,
    /// Run only the entries of these registry files, by name without
    /// `.toml` (and skip the every-gate check).
    pub(crate) files: Vec<String>,
    /// Run only shard `k` of `n`, counted from 1 ([`select`]; and skip the
    /// every-gate check), so that a lane too long for one job is split
    /// across jobs that between them run every entry once.
    pub(crate) shard: Option<(usize, usize)>,
    /// Run the entries with an `#[ignore]`d test too ([`runs_here`]).
    pub(crate) include_ignored: bool,
}

impl Options {
    pub(crate) fn parse(args: &[String]) -> Result<Options, String> {
        let mut o = Options::default();
        let mut it = args.iter();
        while let Some(a) = it.next() {
            match a.as_str() {
                "--check" => o.check_only = true,
                "--keep" => o.keep = true,
                "--uncovered-ok" => o.uncovered_ok = true,
                "--include-ignored" => o.include_ignored = true,
                "--budget" => {
                    let secs = it.next().ok_or_else(|| format!("`--budget` needs a number of seconds\n{USAGE}"))?;
                    match secs.parse::<u64>() {
                        Ok(n) if n > 0 => o.budget_secs = Some(n),
                        _ => {
                            return Err(format!(
                                "`--budget {secs}` is not a whole number of seconds above zero\n{USAGE}"
                            ));
                        }
                    }
                }
                "--scratch" => {
                    let dir = it.next().ok_or_else(|| format!("`--scratch` needs a directory\n{USAGE}"))?;
                    o.scratch = Some(PathBuf::from(dir));
                }
                "--gate" => {
                    let g = it.next().ok_or_else(|| {
                        format!("`--gate` needs a gate: one of {} or {SUBSYSTEM_GATE}\n{USAGE}", GATES.join(", "))
                    })?;
                    if !GATES.contains(&g.as_str()) && g != SUBSYSTEM_GATE {
                        return Err(format!(
                            "`--gate {g}` names no gate: one of {} or {SUBSYSTEM_GATE}\n{USAGE}",
                            GATES.join(", ")
                        ));
                    }
                    o.gates.push(g.clone());
                }
                "--file" => {
                    let f = it.next().ok_or_else(|| format!("`--file` needs a registry file's name\n{USAGE}"))?;
                    o.files.push(f.strip_suffix(".toml").unwrap_or(f).to_string());
                }
                "--shard" => {
                    let s = it.next().ok_or_else(|| format!("`--shard` needs K/N, shard K of N\n{USAGE}"))?;
                    let shard = s
                        .split_once('/')
                        .and_then(|(k, n)| Some((k.parse::<usize>().ok()?, n.parse::<usize>().ok()?)))
                        .filter(|&(k, n)| k >= 1 && k <= n);
                    match shard {
                        Some(kn) => o.shard = Some(kn),
                        None => {
                            return Err(format!(
                                "`--shard {s}` is not K/N, shard K of N with 1 <= K <= N\n{USAGE}"
                            ));
                        }
                    }
                }
                s if s.starts_with('-') => return Err(format!("unknown option `{s}`\n{USAGE}")),
                s => o.names.push(s.to_string()),
            }
        }
        Ok(o)
    }
}

impl Options {
    /// Whether the run is held to part of the registry by `--gate`, `--file`
    /// or `--shard`.
    fn selects(&self) -> bool {
        !self.gates.is_empty() || !self.files.is_empty() || self.shard.is_some()
    }

    /// The selection, as the command line gave it.
    fn selection(&self) -> String {
        let mut parts: Vec<String> = Vec::new();
        parts.extend(self.gates.iter().map(|g| format!("`--gate {g}`")));
        parts.extend(self.files.iter().map(|f| format!("`--file {f}`")));
        if let Some((k, n)) = self.shard {
            parts.push(format!("`--shard {k}/{n}`"));
        }
        parts.join(" ")
    }
}

/// The registry file `c` is in, `<name>.toml`.
pub(crate) fn registry_file(c: &Canary) -> String {
    let path = c.at.rsplit_once(':').map_or(c.at.as_str(), |(p, _)| p);
    path.rsplit('/').next().unwrap_or(path).to_string()
}

/// The entries of `canaries` the selection of `opts` holds a run to, in the
/// registry's order: those for any gate `--gate` names and in any file
/// `--file` names (each, when given), then of those the `--shard` asked for.
/// Refused by name when the selection holds no entry: a file no entry is in,
/// a gate no selected entry is for, a shard dealt nothing.
///
/// A shard is a whole number of registry files. A file's entries mostly
/// change the same crates, so a job that runs them together builds those
/// crates once; and every file is dealt to exactly one of the `n` shards, so
/// the shards between them run every entry once. The files are dealt largest
/// first, each to the shard holding fewest entries so far (the first such),
/// which keeps the shards' lengths within one file's of each other.
pub(crate) fn select<'a>(canaries: &'a [Canary], opts: &Options) -> Result<Vec<&'a Canary>, String> {
    let in_files = |c: &Canary| {
        let file = registry_file(c);
        opts.files.is_empty() || opts.files.iter().any(|f| file == format!("{f}.toml"))
    };
    for f in &opts.files {
        let file = format!("{f}.toml");
        if !canaries.iter().any(|c| registry_file(c) == file) {
            return Err(format!("no entry of {REGISTRY_DIR} is in a file named `{file}`"));
        }
    }
    let picked: Vec<&Canary> = canaries
        .iter()
        .filter(|c| opts.gates.is_empty() || opts.gates.contains(&c.gate))
        .filter(|c| in_files(c))
        .collect();
    if picked.is_empty() {
        return Err(format!("no entry of {REGISTRY_DIR} is selected by {}", opts.selection()));
    }
    let Some((k, n)) = opts.shard else {
        return Ok(picked);
    };
    let mut sizes: BTreeMap<String, usize> = BTreeMap::new();
    for c in &picked {
        *sizes.entry(registry_file(c)).or_default() += 1;
    }
    let mut files: Vec<(String, usize)> = sizes.into_iter().collect();
    files.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
    let mut load = vec![0usize; n];
    let mut dealt: BTreeSet<String> = BTreeSet::new();
    for (file, size) in files {
        let to = (0..n).min_by_key(|&s| (load[s], s)).unwrap_or(0);
        load[to] += size;
        if to + 1 == k {
            dealt.insert(file);
        }
    }
    let shard: Vec<&Canary> = picked.into_iter().filter(|c| dealt.contains(&registry_file(c))).collect();
    if shard.is_empty() {
        return Err(format!(
            "shard {k} of {n} holds no entry: the selection's registry files are fewer than {n}"
        ));
    }
    Ok(shard)
}

/// `cargo xtask canary-registry`, the static half `all` runs: every entry is
/// well formed and names one site, and the check proves itself on a fixture.
/// Gates with no entry are reported here, and fail only `cargo xtask
/// canaries`, which is where the registry is completed against the gates.
pub(crate) fn registry_gate(root: &Path) -> GateResult {
    let (registry, mut refused) = load(root);
    let read = |f: &str| fs::read_to_string(root.join(f)).ok();
    refused.extend(sites(&registry.canaries, &read));
    let mut findings: Vec<String> = refused.iter().map(ToString::to_string).collect();
    match read(WITHOUT_EXPECT) {
        Some(list) => findings.extend(unsaid(&registry.canaries, &list)),
        None => findings.push(format!("{WITHOUT_EXPECT} is missing, so no entry is held to its `expect`")),
    }
    let fixture = self_test();
    if let Err(e) = &fixture {
        findings.push(e.clone());
    }
    if registry.canaries.is_empty() && refused.is_empty() {
        findings.push(format!(
            "SCANNED NOTHING: no canary in {REGISTRY_DIR}/*.toml. Either none is registered, \
             or this gate stopped reading them, and those print the same unless one is an error"
        ));
    }
    let missing = uncovered(&registry.canaries);
    GateResult {
        name: "canary-registry",
        passed: findings.is_empty(),
        scanned: format!(
            "{} canar{} in {} file(s), each edit naming one site; {}; {}; run them with \
             `cargo xtask canaries`",
            registry.canaries.len(),
            if registry.canaries.len() == 1 { "y" } else { "ies" },
            registry.files,
            coverage_line(&missing),
            fixture.unwrap_or_else(|_| "fixture check FAILED".into()),
        ),
        findings,
    }
}

fn coverage_line(missing: &[&str]) -> String {
    if missing.is_empty() {
        format!("every gate {}-{} has an executed canary", GATES[0], GATES[GATES.len() - 1])
    } else {
        format!("no executed canary yet for {}", missing.join(", "))
    }
}

/// `cargo xtask canaries`: check the registry, then run it.
pub(crate) fn gate(root: &Path, opts: &Options) -> GateResult {
    let (registry, mut refused) = load(root);
    let read = |f: &str| fs::read_to_string(root.join(f)).ok();
    let stale = sites(&registry.canaries, &read);
    let stale_names: BTreeSet<String> = stale.iter().map(|r| r.canary.clone()).collect();
    refused.extend(stale);
    let mut findings: Vec<String> = refused.iter().map(ToString::to_string).collect();
    // A root without the list is a fixture's: the tree's own is held to have
    // it by `canary-registry`, which `all` runs.
    if let Some(list) = read(WITHOUT_EXPECT) {
        findings.extend(unsaid(&registry.canaries, &list));
    }
    let fixture_ok = match self_test() {
        Ok(_) => true,
        Err(e) => {
            findings.push(e);
            false
        }
    };

    let mut selected: Vec<&Canary> = Vec::new();
    let mut coverage = String::new();
    if opts.selects() && !opts.names.is_empty() {
        findings.push(format!(
            "canaries are named, or selected by {}, not both: name them, or select them",
            opts.selection()
        ));
    } else if opts.selects() {
        // A part of the registry is held to no gate's coverage: that is the
        // full run's check, and `--check`'s with no selection.
        match select(&registry.canaries, opts) {
            Ok(part) => {
                coverage = format!(
                    "; {} of {} selected by {}",
                    part.len(),
                    registry.canaries.len(),
                    opts.selection()
                );
                selected = part;
            }
            Err(why) => findings.push(why),
        }
    } else if opts.names.is_empty() {
        selected.extend(registry.canaries.iter());
        let missing = uncovered(&registry.canaries);
        if !missing.is_empty() {
            if opts.uncovered_ok {
                coverage = format!(
                    "; {}, reported and not failed on (`--uncovered-ok`)",
                    coverage_line(&missing)
                );
            } else {
                findings.push(format!(
                    "{}: every gate needs at least one entry in {REGISTRY_DIR} whose change \
                     makes its test fail",
                    coverage_line(&missing)
                ));
            }
        }
    } else {
        for n in &opts.names {
            match registry.canaries.iter().find(|c| c.name == *n) {
                Some(c) => selected.push(c),
                None => findings.push(format!("no canary in {REGISTRY_DIR} is named `{n}`")),
            }
        }
    }
    // A stale entry is reported above and not run: its change would apply
    // nowhere, or somewhere it was not written for.
    selected.retain(|c| !stale_names.contains(&c.name));
    let (selected, elsewhere) = runs_here(selected, opts.include_ignored);

    let registry_line = format!(
        "{} canar{} in {} registry file(s){coverage}{elsewhere}",
        registry.canaries.len(),
        if registry.canaries.len() == 1 { "y" } else { "ies" },
        registry.files
    );
    if opts.check_only || !fixture_ok {
        return GateResult {
            name: "canaries",
            passed: findings.is_empty(),
            scanned: format!("{registry_line}; checked, none run"),
            findings,
        };
    }
    if selected.is_empty() {
        findings.push(
            "SCANNED NOTHING: no canary was run, and a run of none passes in the same words \
             as a run of all"
                .into(),
        );
        return GateResult {
            name: "canaries",
            passed: false,
            scanned: format!("{registry_line}; none run"),
            findings,
        };
    }
    let report = execute(root, &selected, opts);
    findings.extend(report.findings);
    GateResult {
        name: "canaries",
        passed: findings.is_empty(),
        scanned: format!("{registry_line}; {}", report.summary),
        findings,
    }
}

/// The entries of `selected` this host runs, and the line naming the rest
/// ([`elsewhere_line`], [`held_back_line`]). An entry whose change is in code
/// this host does not build would change nothing here, and its test would not
/// be built: it is named, and run on a host of its platform. An entry one of
/// whose tests is `#[ignore]`d is named, and run only when `include_ignored`
/// asks for it.
fn runs_here(mut selected: Vec<&Canary>, include_ignored: bool) -> (Vec<&Canary>, String) {
    let elsewhere = elsewhere_line(&selected);
    selected.retain(|c| builds_here(c.platform.as_deref()));
    if include_ignored {
        return (selected, elsewhere);
    }
    let held_back = held_back_line(&selected);
    selected.retain(|c| !runs_an_ignored_test(c));
    (selected, format!("{elsewhere}{held_back}"))
}

/// Whether one of the tests `c` names is `#[ignore]`d. The tree's ignored
/// tests are timings and measurements, which the owner keeps off the
/// development machines (2026-10-19), and such a test run unasked on a loaded
/// host gives a figure nobody asked for and a verdict the host's CPUs decide.
/// So a run takes these entries only when it is asked to with
/// `--include-ignored`, as the scheduled lane's hosted runners are.
fn runs_an_ignored_test(c: &Canary) -> bool {
    c.must_fail.iter().any(|p| matches!(p.kind, ProbeKind::Test { ignored: true, .. }))
}

/// The entries of `selected` held back for an `#[ignore]`d test, named, with
/// the option that runs them: empty when there are none.
fn held_back_line(selected: &[&Canary]) -> String {
    let held: Vec<&str> = selected.iter().filter(|c| runs_an_ignored_test(c)).map(|c| c.name.as_str()).collect();
    if held.is_empty() {
        String::new()
    } else {
        format!(
            "; {} with an #[ignore]d test (a timing or a measurement), not run unless the run is \
             asked with `--include-ignored`: {}",
            held.len(),
            held.join(", ")
        )
    }
}

/// The entries of `selected` this host does not build the code of, named:
/// empty when there are none.
fn elsewhere_line(selected: &[&Canary]) -> String {
    let elsewhere: Vec<String> = selected
        .iter()
        .filter(|c| !builds_here(c.platform.as_deref()))
        .map(|c| format!("{} ({})", c.name, c.platform.as_deref().unwrap_or("?")))
        .collect();
    if elsewhere.is_empty() {
        String::new()
    } else {
        format!(
            "; {} bound to another platform, not run on this host: {}",
            elsewhere.len(),
            elsewhere.join(", ")
        )
    }
}

struct Report {
    summary: String,
    findings: Vec<String>,
}

fn failed_report(why: String) -> Report {
    Report {
        summary: "not run".into(),
        findings: vec![why],
    }
}

/// The directory the copy, its target directory and the logs go under.
fn scratch_dir(opts: &Options) -> PathBuf {
    let dir = opts.scratch.clone().unwrap_or_else(|| {
        std::env::temp_dir().join(format!("engram-canaries-{}", std::process::id()))
    });
    if dir.is_absolute() {
        dir
    } else {
        std::env::current_dir().map_or(dir.clone(), |d| d.join(&dir))
    }
}

/// `path` with its `.` and `..` taken out and its longest existing ancestor
/// canonicalized, so that a directory not made yet compares with the tree.
fn resolved(path: &Path) -> PathBuf {
    let mut plain = PathBuf::new();
    for part in path.components() {
        match part {
            std::path::Component::CurDir => {}
            std::path::Component::ParentDir => {
                plain.pop();
            }
            other => plain.push(other),
        }
    }
    let mut rest = Vec::new();
    let mut at = plain.as_path();
    loop {
        if let Ok(found) = at.canonicalize() {
            return rest.iter().rev().fold(found, |p, part| p.join(part));
        }
        match (at.parent(), at.file_name()) {
            (Some(up), Some(name)) => {
                rest.push(name.to_os_string());
                at = up;
            }
            _ => return plain,
        }
    }
}

/// Takes `scratch` for this run, before anything in it is made or deleted,
/// or says by name why not. The copy may not sit inside what it copies (it
/// would copy itself), nor hold it: the run deletes its scratch directory's
/// `tree/`, `target/` and `logs/`. A directory with anything in it is taken
/// only with [`MARK`] in it, which the run writes in each one it takes.
fn claim_scratch(root: &Path, scratch: &Path) -> Result<(), String> {
    let (s, r) = (resolved(scratch), resolved(root));
    if s.starts_with(&r) {
        return Err(format!(
            "the scratch directory {} is inside the tree it copies; put it elsewhere",
            scratch.display()
        ));
    }
    if r.starts_with(&s) {
        return Err(format!(
            "the scratch directory {} holds the tree it copies, and a run deletes the `tree/`, \
             `target/` and `logs/` in its scratch directory; put it elsewhere",
            scratch.display()
        ));
    }
    let empty = match fs::read_dir(scratch) {
        Ok(mut entries) => entries.next().is_none(),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => true,
        Err(e) => return Err(format!("the scratch directory {} could not be read: {e}", scratch.display())),
    };
    if !empty && !scratch.join(MARK).is_file() {
        return Err(format!(
            "the scratch directory {} holds files and no `{MARK}` mark, so no run of this \
             runner made it, and the `tree/`, `target/` and `logs/` a run deletes there are not \
             its own: name a new or empty directory",
            scratch.display()
        ));
    }
    fs::create_dir_all(scratch)
        .and_then(|()| {
            fs::write(
                scratch.join(MARK),
                "Made by `cargo xtask canaries`. Its next run here deletes tree/, target/ and logs/.\n",
            )
        })
        .map_err(|e| format!("the scratch directory {} could not be made: {e}", scratch.display()))
}

/// The whole run's time, from `--budget`. A run that would outlast what runs
/// it (a CI step's limit) stops itself instead, and gives its verdict.
struct Budget {
    start: std::time::Instant,
    secs: Option<u64>,
}

impl Budget {
    /// xtask waits on real processes in real time; see [`wait_bounded`].
    #[allow(clippy::disallowed_methods)]
    fn start(secs: Option<u64>) -> Budget {
        Budget {
            start: std::time::Instant::now(),
            secs,
        }
    }

    fn left(&self) -> Option<u64> {
        self.secs.map(|s| s.saturating_sub(self.start.elapsed().as_secs()))
    }

    /// The time since the run started: what each probe's time is read from.
    fn elapsed(&self) -> Duration {
        self.start.elapsed()
    }

    fn spent(&self) -> bool {
        self.left() == Some(0)
    }

    /// How long a probe whose own limit is `own` may run, and whether it is
    /// the budget that sets that; `None` once the budget is spent.
    fn allow(&self, own: u64) -> Option<(u64, bool)> {
        match self.left() {
            None => Some((own, false)),
            Some(0) => None,
            Some(left) if left < own => Some((left, true)),
            Some(_) => Some((own, false)),
        }
    }
}

/// Copies the tree, runs the baseline and every canary in the copy, cleans up.
fn execute(root: &Path, canaries: &[&Canary], opts: &Options) -> Report {
    let budget = Budget::start(opts.budget_secs);
    let scratch = scratch_dir(opts);
    let (tree, target, logs) = (scratch.join("tree"), scratch.join("target"), scratch.join("logs"));
    // Before anything is copied or built: a probe whose cargo's toolchain
    // cannot be told would build with the machine's default (L-753).
    if let Err(why) = crate::toolchain_env(&crate::gate_cargo(), &|k| std::env::var_os(k)) {
        return failed_report(why);
    }
    if let Err(why) = claim_scratch(root, &scratch) {
        return failed_report(why);
    }
    // A fresh copy and a fresh build every run. A copy an earlier run left may
    // hold a change that run never reverted. Its build is no better: on
    // Windows a copied file keeps its modification time, older than that
    // build, so cargo would take binaries the earlier run's last canary built
    // from its changed source as fresh, and judge the new copy by them.
    for dir in [&tree, &target] {
        if dir.exists() {
            if let Err(e) = remove_tree(dir) {
                return failed_report(format!(
                    "what an earlier run left at {} could not be removed: {e}",
                    dir.display()
                ));
            }
        }
    }
    let _ = fs::remove_dir_all(&logs);
    if let Err(e) = fs::create_dir_all(&logs) {
        return failed_report(format!("the log directory {} could not be made: {e}", logs.display()));
    }
    let (files, bytes) = match copy_tree(root, &tree) {
        Ok(n) => n,
        Err(e) => return failed_report(format!("the tree could not be copied to {}: {e}", tree.display())),
    };
    println!(
        "canaries: copied {files} file(s), {} MB, to {}; building in {}",
        bytes / (1024 * 1024),
        tree.display(),
        target.display()
    );

    // Every probe's time, build included, in the order they ran.
    let mut times: Vec<Timed> = Vec::new();
    // Each distinct test once, on the copy as it is.
    let mut baseline: BTreeMap<Vec<String>, Option<String>> = BTreeMap::new();
    'baseline: for c in canaries {
        for p in &c.must_fail {
            let key = p.cargo_args();
            if baseline.contains_key(&key) {
                continue;
            }
            if budget.spent() {
                break 'baseline;
            }
            let log = logs.join(format!("baseline-{:02}.log", baseline.len()));
            let (j, secs) = run_probe(p, &tree, &target, &log, &budget);
            times.push(Timed {
                entry: "baseline".into(),
                test: p.describe(),
                secs,
            });
            let failed = (j != Judgement::Passed).then(|| j.describe());
            match &failed {
                None => println!("baseline {}: passes in {secs} s", p.describe()),
                Some(why) => println!("baseline {}: DOES NOT PASS in {secs} s: {why}", p.describe()),
            }
            baseline.insert(key, failed);
        }
    }
    let passing = baseline.values().filter(|v| v.is_none()).count();

    let mut outcomes: Vec<(&Canary, Outcome)> = Vec::new();
    let mut aborted = None;
    for c in canaries {
        // Every canary from here on is named as not run, below.
        if budget.spent() {
            break;
        }
        let unsound = c.must_fail.iter().find_map(|p| {
            baseline
                .get(&p.cargo_args())
                .cloned()
                .flatten()
                .map(|why| (p.describe(), why))
        });
        let mut took = Vec::new();
        let result = if let Some((test, why)) = unsound {
            Outcome::Unsound(format!(
                "{test} does not pass without the change ({why}), so its failing with the \
                 change would prove nothing"
            ))
        } else {
            match Applied::apply(c, &tree) {
                Err(why) => Outcome::NotJudged(why),
                Ok(applied) => {
                    let mut judged = Vec::new();
                    for (k, p) in c.must_fail.iter().enumerate() {
                        let log = logs.join(format!("{}-{k}.log", c.name));
                        let (j, secs) = run_probe(p, &tree, &target, &log, &budget);
                        times.push(Timed {
                            entry: c.name.clone(),
                            test: p.describe(),
                            secs,
                        });
                        took.push(secs);
                        judged.push((p, j));
                    }
                    if let Err(e) = applied.restore() {
                        aborted = Some(e);
                    }
                    outcome(&judged)
                }
            }
        };
        report_progress(c, &result, &took);
        outcomes.push((c, result));
        for profile in ["debug", "release"] {
            prune_superseded(&target.join(profile).join("deps"));
        }
        if aborted.is_some() {
            break;
        }
    }

    let mut findings = verdict(&outcomes);
    if let Some(e) = &aborted {
        findings.push(format!("the run stopped: {e}"));
    }
    if outcomes.len() < canaries.len() {
        let why = match (aborted.is_some(), opts.budget_secs) {
            (false, Some(s)) => format!("the run's budget of {s} s was spent"),
            _ => "the run stopped".to_string(),
        };
        let rest: Vec<String> = canaries[outcomes.len()..]
            .iter()
            .map(|c| format!("`{}`", c.name))
            .collect();
        findings.push(format!(
            "{} of {} canaries were not run, because {why}: {}",
            rest.len(),
            canaries.len(),
            rest.join(", ")
        ));
    }
    if !opts.keep {
        for dir in [&tree, &target] {
            if let Err(e) = remove_tree(dir) {
                eprintln!("canaries: warning: {} was not removed: {e}", dir.display());
            }
        }
    }
    let table = logs.join("times.tsv");
    if let Err(e) = fs::write(&table, times_table(&times)) {
        eprintln!("canaries: warning: the tests' times were not written to {}: {e}", table.display());
    }
    let killed = outcomes.iter().filter(|(_, o)| matches!(o, Outcome::Killed(_))).count();
    let survived = outcomes.iter().filter(|(_, o)| matches!(o, Outcome::Survived(_))).count();
    Report {
        summary: format!(
            "{killed} of {} killed, {survived} survived, {} not judged; {passing} of {} test(s) \
             pass without a change{}; logs in {}",
            outcomes.len(),
            outcomes.len() - killed - survived,
            baseline.len(),
            times_line(&times, budget.elapsed()),
            logs.display()
        ),
        findings,
    }
}

/// How long one probe ran, its build included: a row of `logs/times.tsv`.
/// What a run measured is what sizes the scheduled lane's budgets and the
/// per-test limit ([`DEFAULT_TIMEOUT_SECS`]), the lane's first run included.
struct Timed {
    /// The canary it ran under, or `baseline` for the unchanged copy.
    entry: String,
    /// The probe, as [`Probe::describe`] names it.
    test: String,
    secs: u64,
}

/// `logs/times.tsv`: a header, then one row a probe in the order they ran,
/// seconds first.
fn times_table(times: &[Timed]) -> String {
    let mut out = String::from("seconds\tentry\ttest\n");
    for t in times {
        out.push_str(&t.secs.to_string());
        for field in ["\t", &t.entry, "\t", &t.test, "\n"] {
            out.push_str(field);
        }
    }
    out
}

/// The verdict's account of time: the slowest probe, the first, which
/// builds the dependencies from nothing, and the whole run. Empty when no
/// probe ran.
fn times_line(times: &[Timed], run: Duration) -> String {
    // `rev`: of probes as slow, the first that ran.
    let (Some(first), Some(slowest)) = (times.first(), times.iter().rev().max_by_key(|t| t.secs)) else {
        return String::new();
    };
    format!(
        "; the slowest test took {} s ({}: {}), the first, building from nothing, {} s, and the run {} s",
        slowest.secs,
        slowest.entry,
        slowest.test,
        first.secs,
        run.as_secs()
    )
}

/// One canary's line, with the time each of its tests took, build included.
fn report_progress(c: &Canary, o: &Outcome, took: &[u64]) {
    let head = format!("canary {} ({}, {})", c.name, c.gate, c.what);
    let total: u64 = took.iter().sum();
    let time = match took {
        [] | [_] => format!("in {total} s"),
        each => format!(
            "in {total} s ({})",
            each.iter().map(|s| format!("{s} s")).collect::<Vec<_>>().join(", ")
        ),
    };
    match o {
        Outcome::Killed(lines) => {
            println!("{head}: KILLED {time}");
            for l in lines {
                println!("    {l}");
            }
        }
        Outcome::Survived(test) => println!("{head}: SURVIVED {time}: {test} still passes"),
        Outcome::NotJudged(why) => println!("{head}: NOT JUDGED {time}: {why}"),
        Outcome::Unsound(why) => println!("{head}: UNSOUND: {why}"),
    }
}

/// A canary's edits, made in the copy, with what the files held before.
struct Applied {
    originals: Vec<(PathBuf, Vec<u8>)>,
    restored: bool,
}

impl Applied {
    fn apply(c: &Canary, tree: &Path) -> Result<Applied, String> {
        let read = |f: &str| fs::read_to_string(tree.join(f)).ok();
        let changed = mutate(c, &read).map_err(|r| r.why)?;
        let mut applied = Applied {
            originals: Vec::new(),
            restored: false,
        };
        for (file, text) in changed {
            let path = tree.join(&file);
            let before = fs::read(&path).map_err(|e| format!("`{file}` in the copy: {e}"))?;
            applied.originals.push((path.clone(), before));
            fs::write(&path, text).map_err(|e| format!("`{file}` in the copy: {e}"))?;
        }
        Ok(applied)
    }

    /// Puts every file back byte for byte, and reads it back to be sure: the
    /// next canary's baseline is this copy.
    fn restore(mut self) -> Result<(), String> {
        self.restored = true;
        for (path, bytes) in &self.originals {
            fs::write(path, bytes).map_err(|e| format!("{} was not restored: {e}", path.display()))?;
            if fs::read(path).ok().as_deref() != Some(bytes.as_slice()) {
                return Err(format!("{} does not read back as it was", path.display()));
            }
        }
        Ok(())
    }
}

impl Drop for Applied {
    fn drop(&mut self) {
        if !self.restored {
            for (path, bytes) in &self.originals {
                let _ = fs::write(path, bytes);
            }
        }
    }
}

/// Removes `dir` and everything in it. On Windows a test binary that has just
/// exited can stay open for a moment (a scanner reading it), so a removal
/// that fails is tried again before it is reported.
#[allow(clippy::disallowed_methods)]
fn remove_tree(dir: &Path) -> std::io::Result<()> {
    let mut tries = 0;
    loop {
        match fs::remove_dir_all(dir) {
            Ok(()) => return Ok(()),
            Err(_) if !dir.exists() => return Ok(()),
            Err(e) if tries >= 10 => return Err(e),
            Err(_) => {
                tries += 1;
                std::thread::sleep(Duration::from_millis(500));
            }
        }
    }
}

/// Copies `from` into `to`, leaving out build output and version control.
/// Links are not followed: one that leaves the tree would copy what the tree
/// does not hold.
fn copy_tree(from: &Path, to: &Path) -> std::io::Result<(u64, u64)> {
    fs::create_dir_all(to)?;
    let (mut files, mut bytes) = (0u64, 0u64);
    let mut stack = vec![(from.to_path_buf(), to.to_path_buf())];
    while let Some((src, dst)) = stack.pop() {
        for entry in fs::read_dir(&src)? {
            let entry = entry?;
            let kind = entry.file_type()?;
            let name = entry.file_name();
            let out = dst.join(&name);
            if kind.is_dir() {
                if name == "target" || name == ".git" {
                    continue;
                }
                fs::create_dir_all(&out)?;
                stack.push((entry.path(), out));
            } else if kind.is_file() {
                bytes += fs::copy(entry.path(), &out)?;
                files += 1;
            }
        }
    }
    Ok((files, bytes))
}

/// The variables cargo sets for the package it runs, which here is xtask in
/// the working tree. Passed on, a test that read them would look at the
/// working tree instead of the copy.
fn is_runners_package_var(key: &str) -> bool {
    key.starts_with("CARGO_PKG_")
        || matches!(
            key,
            "CARGO_MANIFEST_DIR"
                | "CARGO_MANIFEST_PATH"
                | "CARGO_CRATE_NAME"
                | "CARGO_BIN_NAME"
                | "CARGO_PRIMARY_PACKAGE"
                | "CARGO_TARGET_TMPDIR"
        )
}

/// The compiler flags a probe builds with, as the variable cargo reads them
/// from: those `var` (the environment) holds, then `-D warnings`.
///
/// CI builds with `RUSTFLAGS=-D warnings`, so there a change that only warns
/// does not build, and no test judges it. Inherited as they stood, the flags
/// of a run started without it built that change, and its test counted it
/// killed: a run on a developer's machine passed entries the scheduled lane
/// judges unbuilt, sixteen of them once (ledger L-1653). The copy builds into
/// a target directory of its own, so the flag rebuilds nothing of the tree's.
/// Cargo reads `CARGO_ENCODED_RUSTFLAGS` instead of `RUSTFLAGS` whenever it
/// is set, empty or not, so the flag is added to it when it is.
fn deny_warnings(var: &dyn Fn(&str) -> Option<std::ffi::OsString>) -> (&'static str, std::ffi::OsString) {
    if let Some(mut encoded) = var("CARGO_ENCODED_RUSTFLAGS") {
        if !encoded.is_empty() {
            encoded.push("\x1f");
        }
        encoded.push("-D\x1fwarnings");
        return ("CARGO_ENCODED_RUSTFLAGS", encoded);
    }
    let mut flags = var("RUSTFLAGS").unwrap_or_default();
    if !flags.is_empty() {
        flags.push(" ");
    }
    flags.push("-D warnings");
    ("RUSTFLAGS", flags)
}

/// The command that runs one probe in the copy: `cargo` with the probe's
/// arguments, building into `target` with `cargo`'s own toolchain
/// ([`crate::toolchain_env`], read from `var`, the environment) and with
/// warnings denied ([`deny_warnings`]), or why that toolchain cannot be told.
fn probe_command(
    p: &Probe,
    tree: &Path,
    target: &Path,
    cargo: &Path,
    var: &dyn Fn(&str) -> Option<std::ffi::OsString>,
) -> Result<Command, String> {
    let toolchain = crate::toolchain_env(cargo, var)?;
    let (flags_var, flags) = deny_warnings(var);
    let mut args = p.cargo_args();
    if matches!(p.kind, ProbeKind::Test { .. }) {
        // libtest's own colour, which `CARGO_TERM_COLOR` does not reach: the
        // judgement reads its lines as plain text. And a passing test's
        // output, where a test that tried nothing says so ([`SKIPPED`]).
        args.extend(["--color".into(), "never".into(), "--show-output".into()]);
    }
    let mut cmd = Command::new(cargo);
    cmd.args(args)
        .envs(toolchain)
        .env(flags_var, flags)
        .current_dir(tree)
        .env("CARGO_TARGET_DIR", target)
        .env("CARGO_PROFILE_DEV_DEBUG", "line-tables-only")
        .env("CARGO_TERM_COLOR", "never")
        .stdin(Stdio::null());
    for (key, _) in std::env::vars_os() {
        if key.to_str().is_some_and(is_runners_package_var) {
            cmd.env_remove(key);
        }
    }
    Ok(cmd)
}

/// Runs one probe in the copy, its output to `log`, and judges it: what it
/// came to, and how many seconds it took, its build included.
fn run_probe(p: &Probe, tree: &Path, target: &Path, log: &Path, budget: &Budget) -> (Judgement, u64) {
    let from = budget.elapsed();
    let j = judged_probe(p, tree, target, log, budget);
    (j, budget.elapsed().saturating_sub(from).as_secs())
}

/// [`run_probe`]'s run and judgement.
fn judged_probe(p: &Probe, tree: &Path, target: &Path, log: &Path, budget: &Budget) -> Judgement {
    let total = budget.secs.unwrap_or(0);
    let Some((limit, budgeted)) = budget.allow(p.timeout_secs) else {
        return Judgement::OverBudget(total);
    };
    let mut cmd = match probe_command(p, tree, target, &crate::gate_cargo(), &|k| std::env::var_os(k)) {
        Ok(cmd) => cmd,
        Err(why) => return Judgement::NotRun(why),
    };
    let file = match fs::File::create(log) {
        Ok(f) => f,
        Err(e) => return Judgement::NotRun(format!("its log {} was not created: {e}", log.display())),
    };
    let out = match file.try_clone() {
        Ok(f) => f,
        Err(e) => return Judgement::NotRun(format!("its log {} was not opened: {e}", log.display())),
    };
    cmd.stdout(out).stderr(file);
    let mut child = match cmd.spawn() {
        Ok(c) => c,
        Err(e) => return Judgement::NotRun(format!("cargo did not start: {e}")),
    };
    let status = match wait_bounded(&mut child, Duration::from_secs(limit)) {
        Ok(Some(s)) => s,
        Ok(None) if budgeted => return Judgement::OverBudget(total),
        Ok(None) => return Judgement::TimedOut(limit),
        Err(e) => return Judgement::NotRun(format!("cargo could not be waited on: {e}")),
    };
    let text = String::from_utf8_lossy(&fs::read(log).unwrap_or_default()).into_owned();
    judge(p, &text, status.success())
}

/// Waits for `child` up to `limit`, then stops it and what it started.
///
/// xtask is an adapter, not engine code: it waits on a real process in real
/// time, which is what the clock and sleep the workspace denies elsewhere are.
#[allow(clippy::disallowed_methods)]
fn wait_bounded(child: &mut Child, limit: Duration) -> std::io::Result<Option<ExitStatus>> {
    let start = std::time::Instant::now();
    loop {
        if let Some(status) = child.try_wait()? {
            return Ok(Some(status));
        }
        if start.elapsed() >= limit {
            kill_tree(child);
            let _ = child.wait();
            return Ok(None);
        }
        std::thread::sleep(Duration::from_millis(200));
    }
}

/// Stops cargo and every process under it. Killing cargo alone leaves its
/// test binary running, holding its executable open against the next build,
/// and killing the test binary alone leaves what the test started (a server
/// it runs) running on into the next canary.
fn kill_tree(child: &mut Child) {
    let pid = child.id();
    if cfg!(windows) {
        let _ = Command::new("taskkill").args(["/F", "/T", "/PID", &pid.to_string()]).output();
    } else {
        // The tree is read from the process table while all of it is alive:
        // a process whose parent has died is adopted by init and no longer
        // looks like part of it. Each process found is stopped before the
        // table is read again, so that none starts another unseen; then all
        // are killed. Cargo is not put in a process group of its own to be
        // killed whole, because then a Ctrl-C at the terminal would stop
        // this runner and leave the test it started running.
        let mut found = BTreeSet::from([pid]);
        signal("STOP", &found);
        for _ in 0..64 {
            let Ok(table) = Command::new("ps").args(["-A", "-o", "pid=", "-o", "ppid="]).output() else {
                break;
            };
            let new: BTreeSet<u32> = children(&String::from_utf8_lossy(&table.stdout), &found)
                .difference(&found)
                .copied()
                .collect();
            if new.is_empty() {
                break;
            }
            signal("STOP", &new);
            found.extend(new);
        }
        signal("KILL", &found);
    }
    let _ = child.kill();
}

/// Sends the signal named `sig` to every process in `pids`.
fn signal(sig: &str, pids: &BTreeSet<u32>) {
    let _ = Command::new("kill")
        .args(["-s", sig])
        .args(pids.iter().map(u32::to_string))
        .output();
}

/// The processes whose parent is in `of`, from a `ps -o pid= -o ppid=` table.
fn children(table: &str, of: &BTreeSet<u32>) -> BTreeSet<u32> {
    table
        .lines()
        .filter_map(|l| {
            let mut ids = l.split_whitespace().map(str::parse::<u32>);
            match (ids.next(), ids.next()) {
                (Some(Ok(pid)), Some(Ok(parent))) if of.contains(&parent) => Some(pid),
                _ => None,
            }
        })
        .collect()
}

/// Deletes test binaries that a newer build of the same target superseded:
/// in `deps`, an older `.exe` or `.pdb` (or, off Windows, an extensionless
/// binary) whose name before its hash has a newer twin. This is the rule
/// every build of this tree follows for disk, applied between canaries.
fn prune_superseded(deps: &Path) -> usize {
    let Ok(entries) = fs::read_dir(deps) else {
        return 0;
    };
    let mut newest: BTreeMap<(String, String), (std::time::SystemTime, PathBuf)> = BTreeMap::new();
    let mut older = Vec::new();
    for e in entries.flatten() {
        let path = e.path();
        let ext = path.extension().and_then(|x| x.to_str()).unwrap_or("").to_string();
        if !matches!(ext.as_str(), "exe" | "pdb" | "") || !path.is_file() {
            continue;
        }
        let Some(stem) = path.file_stem().and_then(|s| s.to_str()) else {
            continue;
        };
        let Some((name, hash)) = stem.rsplit_once('-') else {
            continue;
        };
        if hash.len() != 16 || !hash.bytes().all(|b| b.is_ascii_hexdigit()) {
            continue;
        }
        let Ok(modified) = e.metadata().and_then(|m| m.modified()) else {
            continue;
        };
        let key = (name.to_string(), ext);
        match newest.get(&key) {
            Some((t, _)) if *t >= modified => older.push(path),
            _ => {
                if let Some((_, was)) = newest.insert(key, (modified, path)) {
                    older.push(was);
                }
            }
        }
    }
    older.into_iter().filter(|p| fs::remove_file(p).is_ok()).count()
}

// ─── The registry check's own canary ────────────────────────────────────────

/// A registry the check must refuse in part: `matches-once` is a good entry
/// (written with LF, against a CRLF file), and the other three are each
/// refused for one reason.
const FIXTURE_REGISTRY: &str = r#"
[[canary]]
name = "matches-once"
gate = "G1"
what = "a site the file holds once"
file = "src/lib.rs"
old = '''
pub fn add(a: u32, b: u32) -> u32 {
    a + b
'''
new = '''
pub fn add(a: u32, b: u32) -> u32 {
    a - b
'''
[[canary.must_fail]]
package = "fixture"
test = "arith"
fn = "adds"

[[canary]]
name = "matches-nowhere"
gate = "G1"
what = "a site the file does not hold"
file = "src/lib.rs"
old = "a * b"
new = "a / b"
[[canary.must_fail]]
package = "fixture"
lib = true
fn = "tests::multiplies"

[[canary]]
name = "matches-twice"
gate = "G2"
what = "a site the file holds twice"
file = "src/lib.rs"
old = "u32"
new = "u64"
[[canary.must_fail]]
xtask = "hygiene"

[[canary]]
name = "misspelt-key"
gate = "G3"
what = "a key the entry does not have"
file = "src/lib.rs"
od = "a + b"
new = "a - b"
[[canary.must_fail]]
package = "fixture"
test = "arith"
fn = "adds"
"#;

/// The file [`FIXTURE_REGISTRY`] changes, checked out with CRLF.
const FIXTURE_SOURCE: &str = "pub fn add(a: u32, b: u32) -> u32 {\r\n    a + b\r\n}\r\n";

/// The registry check on its fixture: exactly the three bad entries refused.
fn self_test() -> Result<String, String> {
    let fail = |why: String| {
        Err(format!(
            "SELF-TEST FAILED: {why}. The registry check cannot tell a good entry from a bad \
             one, so its verdict on the registry means nothing"
        ))
    };
    let tables = match parse(FIXTURE_REGISTRY) {
        Ok(t) => t,
        Err(e) => return fail(format!("the fixture does not parse: {e}")),
    };
    let (canaries, mut refused) = canaries_of("<fixture>", tables);
    let read = |f: &str| (f == "src/lib.rs").then(|| FIXTURE_SOURCE.to_string());
    refused.extend(sites(&canaries, &read));
    let names: BTreeSet<&str> = refused.iter().map(|r| r.canary.as_str()).collect();
    let must = BTreeSet::from(["matches-nowhere", "matches-twice", "misspelt-key"]);
    if names != must {
        return fail(format!("it refused {names:?}, and must refuse exactly {must:?}"));
    }
    let good = canaries.iter().find(|c| c.name == "matches-once");
    match good.map(|c| mutate(c, &read)) {
        Some(Ok(changed)) if changed.len() == 1 && changed[0].1.contains("    a - b\r\n") => {
            Ok(format!("fixture refused exactly the {} entries it must", must.len()))
        }
        other => fail(format!(
            "the good entry did not change its CRLF file line for line: {other:?}"
        )),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_probe(func: &str, expect: Option<&str>) -> Probe {
        Probe {
            kind: ProbeKind::Test {
                package: "fixture".into(),
                target: Target::Test("arith".into()),
                func: func.into(),
                ignored: false,
            },
            expect: expect.map(str::to_string),
            timeout_secs: DEFAULT_TIMEOUT_SECS,
            release: false,
        }
    }

    fn canary(name: &str, gate: &str) -> Canary {
        Canary {
            name: name.into(),
            gate: gate.into(),
            what: "a fixture".into(),
            edits: vec![Edit {
                file: "src/lib.rs".into(),
                old: "a + b".into(),
                new: "a - b".into(),
            }],
            must_fail: vec![test_probe("two_and_two_make_four", None)],
            platform: None,
            at: format!("{REGISTRY_DIR}/fixture.toml:1"),
        }
    }

    const PASSED: &str = "\
running 1 test
test two_and_two_make_four ... ok

test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s
";

    const FAILED: &str = "\
running 1 test
test two_and_two_make_four ... FAILED

failures:

---- two_and_two_make_four stdout ----

thread 'two_and_two_make_four' panicked at tests/arith.rs:3:5:
assertion `left == right` failed: two and two
  left: 0
 right: 4
note: run with `RUST_BACKTRACE=1` environment variable to display a backtrace


failures:
    two_and_two_make_four

test result: FAILED. 0 passed; 1 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s

error: test failed, to rerun pass `--test arith`
";

    /// A TEST THAT TRIED NOTHING JUDGES NOTHING (ledger L-1939). A test
    /// that cannot try what it checks on this host returns as a pass and
    /// says so on a line beginning with [`SKIPPED`]; its entry is NOT
    /// JUDGED, with the line's reason, never SURVIVED: a G11 canary on a
    /// host with one filesystem failed the run though the guard held.
    #[test]
    fn a_test_that_says_it_skipped_judges_nothing() {
        let p = test_probe("two_and_two_make_four", None);
        let skipped = format!(
            "running 1 test\ntest two_and_two_make_four ... ok\n\nsuccesses:\n\n\
             ---- two_and_two_make_four stdout ----\n{SKIPPED}no second filesystem here\n\n\
             test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s\n"
        );
        let j = judge(&p, &skipped, true);
        assert_eq!(j, Judgement::NotRun("it skipped: no second filesystem here".into()));
        assert!(!kills(&j));
        assert!(
            matches!(outcome(&[(&p, j)]), Outcome::NotJudged(ref why) if why.contains("no second filesystem here")),
            "a test that tried nothing was judged"
        );
        assert_eq!(judge(&p, PASSED, true), Judgement::Passed, "a pass that says nothing is a pass");
    }

    /// One canary's run: its test still passes with the change in place, so
    /// the change went unnoticed and the canary is not killed. Every test an
    /// entry names must fail: one that catches the change does not excuse
    /// another that does not.
    #[test]
    fn a_canary_whose_test_still_passes_fails_the_canary_run() {
        let p = test_probe("two_and_two_make_four", None);
        let passed = judge(&p, PASSED, true);
        assert_eq!(passed, Judgement::Passed);
        assert!(
            !kills(&passed),
            "a canary whose test still passes was counted as caught"
        );
        assert_eq!(
            outcome(&[(&p, passed.clone())]),
            Outcome::Survived(
                "`cargo test -p fixture --test arith -- two_and_two_make_four --exact`".into()
            ),
        );
        let failed = judge(&p, FAILED, false);
        assert!(kills(&failed), "{failed:?}");
        assert!(
            matches!(outcome(&[(&p, failed.clone()), (&p, passed)]), Outcome::Survived(_)),
            "one test of two catching the change killed the canary"
        );
        assert_eq!(
            outcome(&[(&p, failed)]),
            Outcome::Killed(vec![
                "`cargo test -p fixture --test arith -- two_and_two_make_four --exact`: thread \
                 'two_and_two_make_four' panicked at tests/arith.rs:3:5:"
                    .into(),
                "`cargo test -p fixture --test arith -- two_and_two_make_four --exact`: \
                 assertion `left == right` failed: two and two"
                    .into(),
                "`cargo test -p fixture --test arith -- two_and_two_make_four --exact`:   left: 0"
                    .into(),
                "`cargo test -p fixture --test arith -- two_and_two_make_four --exact`:  right: 4"
                    .into(),
            ]),
        );
    }

    /// A kill is reported by the failed test's own panic. A test that runs
    /// the runner on a fixture prints the fixture's failure — echoed, or
    /// quoted in what the runner rendered — before it fails itself, and the
    /// kill was reported by those lines, the first `panicked at` in its
    /// block, while the test's own failure came after them (ledger L-1753).
    /// A failure with no panic of the test's own thread, one only another
    /// thread of it printed, is still reported from its first.
    #[test]
    fn a_kill_is_reported_by_the_failed_tests_own_panic_not_one_it_printed() {
        let func = "canaries::tests::every_canary_makes_its_test_fail";
        let output = format!(
            "running 1 test\ntest {func} ... FAILED\n\nfailures:\n\n---- {func} stdout ----\n\
             thread 'tests::the_label_is_not_empty' (4410) panicked at src/lib.rs:9:9:\n\
             the label is empty\n\
             canary `label-empties` killed: thread 'tests::the_label_is_not_empty' panicked at src/lib.rs:9:9:\n\n\
             thread '{func}' (5120) panicked at xtask/src/canaries.rs:3290:9:\n\
             the run did not pass: 1 of 2 killed\n\
             note: run with `RUST_BACKTRACE=1` environment variable to display a backtrace\n\n\nfailures:\n    {func}\n"
        );
        assert_eq!(
            failure_lines(&output, func)[..2],
            [
                format!("thread '{func}' (5120) panicked at xtask/src/canaries.rs:3290:9:"),
                "the run did not pass: 1 of 2 killed".to_string(),
            ],
            "the kill was reported by a panic the test printed, not its own"
        );
        let spawned = "running 1 test\ntest t ... FAILED\n\nfailures:\n\n---- t stdout ----\nsome output\n\
                       thread '<unnamed>' (77) panicked at src/a.rs:1:1:\nthe worker refused\n\nfailures:\n    t\n";
        assert_eq!(
            failure_lines(spawned, "t")[..2],
            ["thread '<unnamed>' (77) panicked at src/a.rs:1:1:".to_string(), "the worker refused".to_string()],
            "a failure only another thread of the test printed lost its panic"
        );
    }

    /// A test failing is a kill only when it failed for the canary: a change
    /// that does not build, a test that did not run, and a failure without
    /// the text the entry expects each prove nothing about the gate.
    #[test]
    fn a_change_that_does_not_build_or_a_test_that_does_not_run_is_not_a_kill() {
        let p = test_probe("two_and_two_make_four", None);
        let not_built = "error[E0308]: mismatched types\n --> src/lib.rs:3:5\n\
                         error: could not compile `fixture` (lib) due to 1 previous error\n";
        let j = judge(&p, not_built, false);
        assert!(matches!(j, Judgement::NotBuilt(_)), "{j:?}");
        assert!(!kills(&j));
        let filtered = "running 0 tests\n\ntest result: ok. 0 passed; 0 failed; 0 ignored; \
                        0 measured; 1 filtered out; finished in 0.00s\n";
        let j = judge(&p, filtered, true);
        assert!(matches!(j, Judgement::NotRun(_)), "{j:?}");
        assert!(!kills(&j));
        let ignored = "running 1 test\ntest two_and_two_make_four ... ignored\n";
        let j = judge(&p, ignored, true);
        assert!(matches!(j, Judgement::NotRun(_)), "{j:?}");
        let wrong_reason = test_probe("two_and_two_make_four", Some("index out of bounds"));
        let j = judge(&wrong_reason, FAILED, false);
        assert!(matches!(j, Judgement::FailedOtherwise(_)), "{j:?}");
        assert!(!kills(&j));
        let right_reason = test_probe("two_and_two_make_four", Some("two and two"));
        assert!(kills(&judge(&right_reason, FAILED, false)));
        // The expected text in a compiler warning, before the test ran, is
        // not the test failing with it.
        let quoted = format!(
            "warning: unused variable\n  |     assert!(v.get(9).is_some(), \"index out of bounds\");\n{FAILED}"
        );
        let j = judge(&wrong_reason, &quoted, false);
        assert!(matches!(j, Judgement::FailedOtherwise(_)), "{j:?}");
        let died = "running 1 test\nerror: test failed, to rerun pass `--test arith`\n\n\
                    Caused by:\n  process didn't exit successfully: `arith-0123.exe \
                    two_and_two_make_four --exact` (exit code: 0xc00000fd, STATUS_STACK_OVERFLOW)\n";
        let j = judge(&p, died, false);
        assert!(matches!(j, Judgement::Crashed(_)), "{j:?}");
        assert!(kills(&j));
        assert!(!kills(&Judgement::TimedOut(5)));

        let gate = Probe {
            kind: ProbeKind::Xtask {
                gate: "hygiene".into(),
            },
            expect: None,
            timeout_secs: 60,
            release: false,
        };
        let j = judge(&gate, "[FAIL] hygiene      3 rule(s)\n       - a value is built outside\n", false);
        assert_eq!(j, Judgement::Failed(vec!["- a value is built outside".into()]));
        assert_eq!(judge(&gate, "[PASS] hygiene      3 rule(s)\n", true), Judgement::Passed);
        assert!(matches!(judge(&gate, "[FAIL] hygienic  x\n", false), Judgement::NotRun(_)));
    }

    /// The run: one surviving canary among killed ones fails it, by name, and
    /// a run whose every canary was killed passes.
    #[test]
    fn a_canary_whose_test_still_passes_fails_the_run() {
        let caught = canary("addition-subtracts", "G1");
        let missed = canary("label-changes", "G4");
        let findings = verdict(&[
            (&caught, Outcome::Killed(vec!["left: 0".into()])),
            (&missed, Outcome::Survived("`cargo test -p fixture --lib`".into())),
        ]);
        assert_eq!(findings.len(), 1, "a canary whose test still passes passed the run: {findings:?}");
        assert!(findings[0].contains("canary `label-changes`"), "{findings:?}");
        assert!(findings[0].contains("still passes"), "{findings:?}");
        assert!(findings[0].contains("G4"), "{findings:?}");
        let unsound = verdict(&[(&caught, Outcome::Unsound("it fails anyway".into()))]);
        assert_eq!(unsound.len(), 1, "{unsound:?}");
        assert!(verdict(&[(&caught, Outcome::Killed(Vec::new()))]).is_empty());
    }

    /// An entry whose `old` text its file does not hold changes nothing, and
    /// its test passes for that reason; one whose text is there twice could
    /// change the wrong site. Both are refused by name before anything runs.
    #[test]
    fn an_entry_whose_text_is_not_in_the_file_is_refused() {
        let source = "pub fn add(a: u32, b: u32) -> u32 {\n    a + b\n}\n";
        let read = |f: &str| (f == "src/lib.rs").then(|| source.to_string());
        let mut absent = canary("moved-away", "G1");
        absent.edits[0].old = "a * b".into();
        let mut twice = canary("said-twice", "G1");
        twice.edits[0].old = "u32".into();
        let mut missing = canary("no-such-file", "G1");
        missing.edits[0].file = "src/gone.rs".into();
        let found = canary("found-once", "G1");
        let refused = sites(&[absent, twice, missing, found.clone()], &read);
        let by: Vec<(&str, &str)> = refused.iter().map(|r| (r.canary.as_str(), r.why.as_str())).collect();
        assert_eq!(by.len(), 3, "an entry whose text is not in its file was accepted: {by:?}");
        assert_eq!(by[0].0, "moved-away");
        assert!(by[0].1.contains("not in `src/lib.rs`"), "{by:?}");
        assert_eq!(by[1].0, "said-twice");
        assert!(by[1].1.contains("3 times"), "{by:?}");
        assert_eq!(by[2].0, "no-such-file");
        assert_eq!(
            mutate(&found, &read).unwrap(),
            vec![("src/lib.rs".to_string(), source.replace("a + b", "a - b"))]
        );
        assert!(self_test().is_ok(), "{:?}", self_test());
    }

    /// Entries are written with LF and a checkout may give a file CRLF: the
    /// entry matches it line for line, and the change keeps its endings.
    #[test]
    fn an_entry_written_with_lf_matches_a_file_checked_out_with_crlf() {
        let source = "fn f() {\r\n    let x = 1;\r\n    x\r\n}\r\n";
        let read = |_: &str| Some(source.to_string());
        let mut c = canary("crlf", "G1");
        c.edits[0].old = "    let x = 1;\n    x\n".into();
        c.edits[0].new = "    let x = 2;\n    x\n".into();
        assert_eq!(
            mutate(&c, &read).unwrap()[0].1,
            "fn f() {\r\n    let x = 2;\r\n    x\r\n}\r\n"
        );
    }

    /// The code an entry names changes after the entry is written: its `old`
    /// text, there when it was registered, is in its file no longer — in its
    /// first edit or a later one. The check `cargo xtask all` runs
    /// (`canary-registry`) and `cargo xtask canaries --check` both refuse
    /// the entry by name, so the developer who moved the site hears of it,
    /// not the scheduled run that would find the canary changing nothing.
    #[test]
    fn a_canary_whose_old_text_is_no_longer_in_its_file_fails_the_registry() {
        let root = scratch("registry-moved-site");
        write(&root, "src/lib.rs", "pub fn add(a: u32, b: u32) -> u32 {\n    a + b\n}\n");
        write(&root, "src/label.rs", "pub fn label() -> &'static str {\n    \"fixture\"\n}\n");
        write(
            &root,
            "xtask/canaries/moved.toml",
            "[[canary]]\nname = \"adds-subtracts\"\ngate = \"G1\"\nwhat = \"x\"\nfile = \"src/lib.rs\"\n\
             old = \"a + b\"\nnew = \"a - b\"\n[[canary.must_fail]]\npackage = \"fixture\"\n\
             test = \"arith\"\nfn = \"adds\"\n\n\
             [[canary]]\nname = \"label-and-sum-change\"\ngate = \"G2\"\nwhat = \"x\"\nfile = \"src/lib.rs\"\n\
             old = \"u32 {\"\nnew = \"u32 { 0 }\\nfn unused() -> u32 {\"\n\
             [[canary.edit]]\nfile = \"src/label.rs\"\nold = '\"fixture\"'\nnew = '\"changed\"'\n\
             [[canary.must_fail]]\npackage = \"fixture\"\nlib = true\nfn = \"tests::the_label_is_not_empty\"\n",
        );
        write(&root, WITHOUT_EXPECT, "adds-subtracts adds\nlabel-and-sum-change tests::the_label_is_not_empty\n");
        let check = |root: &Path| {
            let all = registry_gate(root);
            let canaries = gate(root, &Options { check_only: true, uncovered_ok: true, ..Options::default() });
            (all, canaries)
        };
        let (all, canaries) = check(&root);
        assert!(all.passed, "the registry refused entries whose sites are there: {}", all.render());
        assert!(canaries.passed, "{}", canaries.render());

        // The sum is written the other way round, and the label renamed.
        write(&root, "src/lib.rs", "pub fn add(a: u32, b: u32) -> u32 {\n    b + a\n}\n");
        write(&root, "src/label.rs", "pub fn label() -> &'static str {\n    \"renamed\"\n}\n");
        let (all, canaries) = check(&root);
        for result in [&all, &canaries] {
            assert!(
                !result.passed,
                "an entry whose old text is no longer in its file passed the registry: {}",
                result.render()
            );
            for (name, file) in [("adds-subtracts", "src/lib.rs"), ("label-and-sum-change", "src/label.rs")] {
                assert!(
                    result
                        .findings
                        .iter()
                        .any(|f| f.contains(&format!("canary `{name}`")) && f.contains(&format!("not in `{file}`"))),
                    "{name}'s site in {file} went unreported: {:?}",
                    result.findings
                );
            }
        }
        assert!(canaries.scanned.contains("none run"), "{}", canaries.render());
        let _ = fs::remove_dir_all(&root);
    }

    /// AN ENTRY SAYS WHAT ITS TEST'S FAILURE PRINTS, or is one of those that did not when the
    /// rule came. The list of them only shrinks: a line that names no such entry is refused, and
    /// so is one more line than there were.
    #[test]
    fn an_entry_without_an_expect_is_refused_unless_it_was_there_before_the_rule() {
        let mut said = canary("says-it", "G1");
        said.must_fail = vec![test_probe("one", Some("the sum is wrong"))];
        let mut old = canary("was-there", "G1");
        old.must_fail = vec![
            test_probe("one", None),
            test_probe("two", Some("the sum is wrong")),
            Probe {
                kind: ProbeKind::Xtask { gate: "hygiene".into() },
                ..test_probe("", None)
            },
        ];
        let mut new = canary("is-new", "G1");
        new.must_fail = vec![test_probe("one", None)];
        let list = "# why\n\nwas-there one\nwas-there xtask hygiene\n";

        assert_eq!(unsaid(&[said.clone(), old.clone()], list), Vec::<String>::new());
        let refused = unsaid(&[said.clone(), old.clone(), new.clone()], list);
        assert_eq!(refused.len(), 1, "{refused:?}");
        assert!(refused[0].contains("`is-new`") && refused[0].contains("nothing says how"), "{refused:?}");
        // Each test of an entry is held by itself.
        let refused = unsaid(std::slice::from_ref(&old), "was-there one\n");
        assert!(refused.len() == 1 && refused[0].contains("cargo xtask hygiene"), "{refused:?}");
        // The debt is paid, or the entry is gone.
        old.must_fail[0].expect = Some("the sum is wrong".into());
        for canaries in [&[said.clone(), old.clone()][..], std::slice::from_ref(&old)] {
            let refused = unsaid(canaries, list);
            assert!(refused.len() == 1 && refused[0].contains(":3: `was-there one` names no entry"), "{refused:?}");
        }
        assert_eq!(unsaid(std::slice::from_ref(&said), list).len(), 2);
        let twice = unsaid(&[old], "was-there xtask hygiene\nwas-there xtask hygiene\n");
        assert!(twice.len() == 1 && twice[0].contains("on line 1 already"), "{twice:?}");
        // One more than there were, though each names an entry.
        let mut many = said;
        many.must_fail = (0..=WITHOUT_EXPECT_MOST).map(|i| test_probe(&format!("t{i}"), None)).collect();
        let list: String = many.must_fail.iter().map(|p| format!("{} {}\n", many.name, p.named())).collect();
        let refused = unsaid(&[many], &list);
        assert!(refused.len() == 1 && refused[0].contains("at most"), "{refused:?}");
    }

    /// The most is what the tree's list holds: a line taken out takes one off it, so none comes
    /// back in its place.
    #[test]
    fn the_list_of_entries_without_an_expect_is_as_long_as_its_most() {
        let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("..");
        let list = fs::read_to_string(root.join(WITHOUT_EXPECT)).expect("the list");
        let names = list.lines().filter(|l| !l.trim().is_empty() && !l.starts_with('#')).count();
        assert_eq!(names, WITHOUT_EXPECT_MOST, "take off WITHOUT_EXPECT_MOST what was taken out of {WITHOUT_EXPECT}");
    }

    /// A full run requires every gate G1 to G12 to have an executed canary,
    /// and names the gates that have none.
    #[test]
    fn a_gate_with_no_executed_canary_fails_the_registry() {
        // Every gate but the last.
        let (last, rest) = GATES.split_last().expect("the plan has gates");
        let but_last: Vec<Canary> = rest
            .iter()
            .map(|g| canary(&format!("c-{}", g.to_lowercase()), g))
            .collect();
        assert_eq!(uncovered(&but_last), vec![*last], "a gate with no canary went unreported");
        let mut all = but_last.clone();
        all.push(canary(&format!("c-{}", last.to_lowercase()), last));
        assert!(uncovered(&all).is_empty());

        let root = scratch("registry-coverage");
        write(&root, "src/lib.rs", "pub fn add(a: u32, b: u32) -> u32 {\n    a + b\n}\n");
        let mut toml = String::new();
        for g in rest {
            toml.push_str(&format!(
                "[[canary]]\nname = \"c-{}\"\ngate = \"{g}\"\nwhat = \"x\"\nfile = \"src/lib.rs\"\n\
                 old = \"a + b\"\nnew = \"a - b\"\n[[canary.must_fail]]\npackage = \"fixture\"\n\
                 test = \"arith\"\nfn = \"adds\"\n\n",
                g.to_lowercase()
            ));
        }
        write(&root, "xtask/canaries/but-last.toml", &toml);
        let checked = gate(&root, &Options { check_only: true, ..Options::default() });
        assert!(!checked.passed, "a registry missing {last} passed: {:?}", checked.findings);
        assert_eq!(checked.findings.len(), 1, "{:?}", checked.findings);
        assert!(
            checked.findings[0].contains(&format!("no executed canary yet for {last}:")),
            "{:?}",
            checked.findings
        );
        let named = gate(
            &root,
            &Options { check_only: true, names: vec!["c-g1".into()], ..Options::default() },
        );
        assert!(named.passed, "a run of named canaries is not held to every gate: {:?}", named.findings);
        let _ = fs::remove_dir_all(&root);

        // One entry cannot stand for every gate: its one change and one test
        // would prove every gate. A list is refused by name, and a registry
        // holding only that entry leaves every gate uncovered.
        let root = scratch("registry-one-for-all");
        write(&root, "src/lib.rs", "pub fn add(a: u32, b: u32) -> u32 {\n    a + b\n}\n");
        let list: Vec<String> = GATES.iter().map(|g| format!("\"{g}\"")).collect();
        write(
            &root,
            "xtask/canaries/all.toml",
            &format!(
                "[[canary]]\nname = \"one-for-all\"\ngate = [{}]\nwhat = \"x\"\nfile = \"src/lib.rs\"\n\
                 old = \"a + b\"\nnew = \"a - b\"\n[[canary.must_fail]]\npackage = \"fixture\"\n\
                 test = \"arith\"\nfn = \"adds\"\n",
                list.join(", ")
            ),
        );
        let checked = gate(&root, &Options { check_only: true, ..Options::default() });
        assert!(!checked.passed, "one entry listing every gate covered them all: {:?}", checked.findings);
        assert!(
            checked.findings.iter().any(|f| f.contains("canary `one-for-all`") && f.contains("`gate` is a list")),
            "{:?}",
            checked.findings
        );
        assert!(
            checked.findings.iter().any(|f| f.contains(&format!("no executed canary yet for {}", GATES.join(", ")))),
            "{:?}",
            checked.findings
        );
        let _ = fs::remove_dir_all(&root);
    }

    /// `--uncovered-ok` runs every entry, as a full run does, and reports the
    /// gates that have none without failing on them, so that while a gate has
    /// none a canary that survives still fails the run on its own account;
    /// without the option the same registry fails.
    #[test]
    fn a_full_run_can_report_a_gate_with_no_canary_without_failing_on_it() {
        let root = scratch("registry-uncovered-ok");
        write(&root, "src/lib.rs", "pub fn add(a: u32, b: u32) -> u32 {\n    a + b\n}\n");
        write(
            &root,
            "xtask/canaries/one.toml",
            "[[canary]]\nname = \"c-g1\"\ngate = \"G1\"\nwhat = \"x\"\nfile = \"src/lib.rs\"\n\
             old = \"a + b\"\nnew = \"a - b\"\n[[canary.must_fail]]\npackage = \"fixture\"\n\
             test = \"arith\"\nfn = \"adds\"\n",
        );
        let opts = Options::parse(&["--check".to_string(), "--uncovered-ok".to_string()]).unwrap();
        let reported = gate(&root, &opts);
        assert!(reported.passed, "{}", reported.render());
        assert!(
            reported.scanned.contains(&format!("no executed canary yet for {}", GATES[1..].join(", "))),
            "the gates with no entry went unreported: {}",
            reported.render()
        );
        let strict = gate(&root, &Options { check_only: true, ..Options::default() });
        assert!(!strict.passed, "{}", strict.render());
        let _ = fs::remove_dir_all(&root);
    }

    /// An entry whose change is in code one platform builds names it, and a
    /// host of another platform names the entry and runs it not: there the
    /// change is never compiled, and its test never built, so it would be
    /// judged not run and fail every run on a host it cannot be killed on.
    #[test]
    fn an_entry_bound_to_another_platform_is_named_and_not_run() {
        let entry = |name: &str, platform: &str| {
            format!(
                "[[canary]]\nname = \"{name}\"\ngate = \"G11\"\nplatform = \"{platform}\"\nwhat = \"x\"\n\
                 file = \"src/lib.rs\"\nold = \"a + b\"\nnew = \"a - b\"\n\n[[canary.must_fail]]\npackage = \"p\"\n\
                 test = \"t\"\nfn = \"f\"\n"
            )
        };
        let text = [entry("on-windows", "windows"), entry("on-linux", "linux"), entry("on-macos", "macos")].concat();
        let (good, refused) = canaries_of("f.toml", parse(&text).unwrap());
        assert!(refused.is_empty(), "{refused:?}");
        // What `gate` runs and names, from the selection it makes.
        let (run, line) = runs_here(good.iter().collect(), false);
        let run: Vec<&str> = run.iter().map(|c| c.name.as_str()).collect();
        assert!(run.len() <= 1, "one host builds one of the three, and runs only it: {run:?}");
        for c in &good {
            assert_eq!(
                run.contains(&c.name.as_str()),
                builds_here(c.platform.as_deref()),
                "an entry is run exactly when this host builds its platform's code: {run:?}"
            );
            assert_eq!(
                line.contains(&c.name),
                !run.contains(&c.name.as_str()),
                "an entry is named exactly when it is not run here: {line}"
            );
        }
        assert!(builds_here(None), "an entry bound to no platform runs everywhere");
        let (_, refused) = canaries_of("f.toml", parse(&entry("on-plan9", "plan9")).unwrap());
        assert!(refused.iter().any(|r| r.why.contains("`plan9` is not a platform")), "{refused:?}");
    }

    /// An entry one of whose tests is `#[ignore]`d runs only in a run that
    /// asks for it with `--include-ignored`, and any other run names it and
    /// runs it not. The tree's ignored tests are timings and measurements,
    /// which the owner keeps off the development machine (2026-10-19): a
    /// `--gate G4` or a full run there ran two of them unasked, the V5 key
    /// hit's twelve readers and its release floor (V10+G10/run, Runs A and
    /// B). The scheduled lane, on hosted runners, asks for them.
    #[test]
    fn an_entry_with_an_ignored_test_is_named_and_run_only_when_asked() {
        let entry = |name: &str, ignored: &str| {
            format!(
                "[[canary]]\nname = \"{name}\"\ngate = \"G4\"\nwhat = \"x\"\nfile = \"src/lib.rs\"\n\
                 old = \"a + b\"\nnew = \"a - b\"\n\n[[canary.must_fail]]\npackage = \"p\"\ntest = \"t\"\n\
                 fn = \"plain\"\n\n[[canary.must_fail]]\npackage = \"p\"\ntest = \"t\"\nfn = \"timed\"\n{ignored}"
            )
        };
        let text = [entry("times-a-lock", "ignored = true\n"), entry("counts-a-lock", "")].concat();
        let (good, refused) = canaries_of("f.toml", parse(&text).unwrap());
        assert!(refused.is_empty(), "{refused:?}");

        let (run, line) = runs_here(good.iter().collect(), false);
        let run: Vec<&str> = run.iter().map(|c| c.name.as_str()).collect();
        assert_eq!(
            run,
            ["counts-a-lock"],
            "an entry with an #[ignore]d test was run by a run that did not ask for it: {line}"
        );
        assert!(
            line.contains("times-a-lock") && line.contains("--include-ignored"),
            "the entry held back was not named, with the option that runs it: {line}"
        );
        assert!(!line.contains("counts-a-lock"), "an entry that runs was named as held back: {line}");

        let (run, line) = runs_here(good.iter().collect(), true);
        let run: Vec<&str> = run.iter().map(|c| c.name.as_str()).collect();
        assert_eq!(run, ["times-a-lock", "counts-a-lock"], "`--include-ignored` held an entry back: {line}");
        assert!(line.is_empty(), "a run that runs every entry named one as held back: {line}");

        let asked = Options::parse(&["--include-ignored".to_string()]).unwrap();
        assert_eq!(asked, Options { include_ignored: true, ..Options::default() });
        assert!(!Options::default().include_ignored, "a run includes the ignored tests unasked");
    }

    /// The reader takes the TOML the registry is written in, and refuses by
    /// name what it does not take: an unknown key, an unknown table, a key
    /// outside any table.
    #[test]
    fn a_registry_entry_the_reader_does_not_take_is_refused_by_name() {
        let tables = parse(
            "# a comment\n[[canary]]\nname = 'x' # trailing\nold = '''\nline \"one\"\n  two\\n\n'''\n\
             new = \"\"\"\nq\\t\\\"\\u00e9 \\\n   joined\"\"\"\ngate = [\"G1\", 'G2',\n]\nlib = true\nn = 30\n",
        )
        .unwrap();
        assert_eq!(tables.len(), 1);
        let keys: BTreeMap<&str, &Value> = tables[0].keys.iter().map(|(k, v, _)| (k.as_str(), v)).collect();
        assert_eq!(keys["name"], &Value::Str("x".into()));
        assert_eq!(keys["old"], &Value::Str("line \"one\"\n  two\\n\n".into()));
        assert_eq!(keys["new"], &Value::Str("q\t\"\u{e9} joined".into()));
        assert_eq!(keys["gate"], &Value::List(vec!["G1".into(), "G2".into()]));
        assert_eq!(keys["lib"], &Value::Bool(true));
        assert_eq!(keys["n"], &Value::Int(30));

        for (text, why) in [
            ("[canary]\n", "array tables"),
            ("[[canaries]]\n", "not a table the registry has"),
            ("name = \"x\"\n", "before any table"),
            ("[[canary]]\nname = \"x\" gate = \"G1\"\n", "one key, or one table, per line"),
            ("[[canary]]\nname = \"x\nnew\"\n", "does not end on its line"),
            ("[[canary]]\nname = \"x\"\nname = \"y\"\n", "set twice"),
            ("[[canary]]\nold = '''\nnever closed\n", "with no end"),
            ("[[canary]]\nn = 1.5\n", "one key, or one table, per line"),
        ] {
            let err = parse(text).expect_err(text);
            assert!(err.contains(why), "{text:?}: {err}");
        }

        let tables = parse(FIXTURE_REGISTRY).unwrap();
        let (good, refused) = canaries_of("f.toml", tables);
        assert_eq!(good.len(), 3);
        let misspelt: Vec<&Refusal> = refused.iter().filter(|r| r.canary == "misspelt-key").collect();
        assert!(
            misspelt.iter().any(|r| r.why.contains("`od`")),
            "a misspelt key was skipped in silence: {refused:?}"
        );
    }

    /// A temporary root, emptied, named for its test and this process.
    fn scratch(name: &str) -> PathBuf {
        let root = std::env::temp_dir().join(format!("engram-xtask-canaries-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(&root).unwrap();
        root
    }

    fn write(root: &Path, rel: &str, text: &str) {
        let path = root.join(rel);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(path, text).unwrap();
    }

    const FIXTURE_LIB: &str = "\
//! A crate the canary runner's own tests change.

/// The sum of two numbers.
pub fn add(a: u32, b: u32) -> u32 {
    a + b
}

/// A name that is never empty.
pub fn label() -> &'static str {
    \"seven\"
}

#[cfg(test)]
mod tests {
    #[test]
    fn the_label_is_not_empty() {
        assert!(!super::label().is_empty(), \"the label is empty\");
    }
}
";

    const FIXTURE_TEST: &str = "\
#[test]
fn two_and_two_make_four() {
    assert_eq!(fixture::add(2, 2), 4, \"two and two\");
}
";

    const SUBTRACTS: &str = "\
[[canary]]
name = \"addition-subtracts\"
gate = \"G1\"
what = \"the sum is a difference\"
file = \"src/lib.rs\"
old = \"a + b\"
new = \"a - b\"

[[canary.must_fail]]
package = \"fixture\"
test = \"arith\"
fn = \"two_and_two_make_four\"
expect = \"two and two\"
";

    /// A whole crate, with its own workspace so that it joins no other, and a
    /// registry holding `entries`.
    fn fixture_crate(name: &str, entries: &str) -> PathBuf {
        let root = scratch(name);
        fixture_at(&root, entries);
        root
    }

    /// [`fixture_crate`]'s files, written at `root`.
    fn fixture_at(root: &Path, entries: &str) {
        let root = root.to_path_buf();
        write(
            &root,
            "Cargo.toml",
            "[package]\nname = \"fixture\"\nversion = \"0.1.0\"\nedition = \"2021\"\npublish = false\n\n[workspace]\n",
        );
        write(&root, "src/lib.rs", FIXTURE_LIB);
        write(&root, "tests/arith.rs", FIXTURE_TEST);
        write(&root, "xtask/canaries/fixture.toml", entries);
    }

    /// Every file under `root`, with its bytes and when it was last written.
    /// A file that was changed and put back reads the same, but was written.
    fn snapshot(root: &Path) -> BTreeMap<PathBuf, (Vec<u8>, Option<std::time::SystemTime>)> {
        let mut files = BTreeMap::new();
        let mut dirs = vec![root.to_path_buf()];
        while let Some(dir) = dirs.pop() {
            for e in fs::read_dir(&dir).unwrap().flatten() {
                let path = e.path();
                if path.is_dir() {
                    dirs.push(path);
                    continue;
                }
                let written = e.metadata().and_then(|m| m.modified()).ok();
                let rel = path.strip_prefix(root).unwrap().to_path_buf();
                files.insert(rel, (fs::read(&path).unwrap(), written));
            }
        }
        files
    }

    /// The runner end to end, on a real crate and a real cargo: a canary
    /// whose change its test does not notice fails the run, by name, while
    /// the canary beside it that its test catches is reported killed.
    #[test]
    fn a_canary_whose_test_still_passes_fails_the_runner() {
        let entries = format!(
            "{SUBTRACTS}
[[canary]]
name = \"label-changes\"
gate = \"G4\"
what = \"the label is another word, which no test looks at\"
file = \"src/lib.rs\"
old = '\"seven\"'
new = '\"eight\"'

[[canary.must_fail]]
package = \"fixture\"
lib = true
fn = \"tests::the_label_is_not_empty\"
"
        );
        let root = fixture_crate("runner-survivor", &entries);
        let work = scratch("runner-survivor-scratch");
        let before = snapshot(&root);
        // Every entry, as the scheduled lane runs them while some gate has
        // none: the gap is reported, and the survivor still fails the run.
        let result = gate(
            &root,
            &Options { scratch: Some(work.clone()), uncovered_ok: true, ..Options::default() },
        );
        assert!(!result.passed, "a canary whose test still passes passed the runner: {}", result.render());
        assert_eq!(result.findings.len(), 1, "{}", result.render());
        assert!(result.findings[0].contains("canary `label-changes`"), "{}", result.render());
        assert!(result.findings[0].contains("still passes"), "{}", result.render());
        assert!(result.scanned.contains("1 of 2 killed, 1 survived"), "{}", result.render());
        assert!(snapshot(&root) == before, "the run edited the working tree, if only to put it back");
        assert_eq!(fs::read_to_string(root.join("src/lib.rs")).unwrap(), FIXTURE_LIB);
        let _ = fs::remove_dir_all(&root);
        let _ = fs::remove_dir_all(&work);
    }

    /// The runner end to end, the other way: when every canary's change makes
    /// its test fail, the run passes. The working tree is never edited, and
    /// the copy and its builds are gone afterwards while the logs stay.
    #[test]
    fn every_canary_makes_its_test_fail() {
        let entries = format!(
            "{SUBTRACTS}
[[canary]]
name = \"label-empties\"
gate = \"G4\"
what = \"the label is empty\"
file = \"src/lib.rs\"
old = '\"seven\"'
new = '\"\"'

[[canary.must_fail]]
package = \"fixture\"
lib = true
fn = \"tests::the_label_is_not_empty\"
expect = \"the label is empty\"
"
        );
        let root = fixture_crate("runner-all-killed", &entries);
        let work = scratch("runner-all-killed-scratch");
        let before = snapshot(&root);
        let result = gate(
            &root,
            &Options { scratch: Some(work.clone()), uncovered_ok: true, ..Options::default() },
        );
        assert!(result.passed, "{}", result.render());
        assert!(result.scanned.contains("no executed canary yet for G2, G3, G5"), "{}", result.render());
        assert!(result.scanned.contains("2 of 2 killed"), "{}", result.render());
        assert!(result.scanned.contains("2 of 2 test(s) pass without a change"), "{}", result.render());
        // Restored bytes would read the same: what was never written was
        // never edited.
        assert!(snapshot(&root) == before, "the run edited the working tree, if only to put it back");
        assert_eq!(fs::read_to_string(root.join("src/lib.rs")).unwrap(), FIXTURE_LIB);
        assert!(!work.join("tree").exists(), "the copy was left behind");
        assert!(!work.join("target").exists(), "the copy's builds were left behind");
        assert!(work.join("logs").join("addition-subtracts-0.log").is_file());
        let _ = fs::remove_dir_all(&root);
        let _ = fs::remove_dir_all(&work);
    }

    /// The gate end to end, for an entry that names several tests, as the
    /// entries for the engine workers' share do: every test it names is run
    /// under its change, and one that still passes fails the gate by name,
    /// though the test before it caught the change. A runner that judged a
    /// canary by its first test alone would count this one killed.
    #[test]
    fn a_canary_whose_test_still_passes_fails_the_gate() {
        let entries = "\
[[canary]]
name = \"the-sum-is-caught-and-the-label-is-not\"
gate = \"G4\"
what = \"the sum is a difference, which the first of its two tests looks at\"
file = \"src/lib.rs\"
old = \"a + b\"
new = \"a - b\"

[[canary.must_fail]]
package = \"fixture\"
test = \"arith\"
fn = \"two_and_two_make_four\"
expect = \"two and two\"

[[canary.must_fail]]
package = \"fixture\"
lib = true
fn = \"tests::the_label_is_not_empty\"
";
        let root = fixture_crate("runner-several-tests", entries);
        let work = scratch("runner-several-tests-scratch");
        let result = gate(
            &root,
            &Options {
                scratch: Some(work.clone()),
                names: vec!["the-sum-is-caught-and-the-label-is-not".into()],
                ..Options::default()
            },
        );
        assert!(
            !result.passed,
            "a canary one of whose tests still passes passed the gate: {}",
            result.render()
        );
        assert_eq!(result.findings.len(), 1, "{}", result.render());
        assert!(result.findings[0].contains("canary `the-sum-is-caught-and-the-label-is-not`"), "{}", result.render());
        assert!(
            result.findings[0].contains("still passes") && result.findings[0].contains("tests::the_label_is_not_empty"),
            "the finding does not name the test that still passes: {}",
            result.render()
        );
        assert!(result.scanned.contains("0 of 1 killed, 1 survived"), "{}", result.render());
        let _ = fs::remove_dir_all(&root);
        let _ = fs::remove_dir_all(&work);
    }

    /// A change that makes its test hang is stopped at the entry's limit and
    /// reported, not waited on for ever, and a hang is not a kill: it names
    /// nothing the test caught.
    #[test]
    fn a_test_that_hangs_is_stopped_at_its_limit_and_is_not_a_kill() {
        let entries = "\
[[canary]]
name = \"the-sum-never-arrives\"
gate = \"G4\"
what = \"the sum is a difference, which the waiting test waits for in vain\"
file = \"src/lib.rs\"
old = \"a + b\"
new = \"a - b\"

[[canary.must_fail]]
package = \"fixture\"
test = \"wait\"
fn = \"waits_for_the_sum\"
timeout_secs = 20
";
        let root = fixture_crate("runner-hang", entries);
        write(&root, "tests/wait.rs", WAITS_FOR_THE_SUM);
        let work = scratch("runner-hang-scratch");
        let result = gate(
            &root,
            &Options {
                scratch: Some(work.clone()),
                names: vec!["the-sum-never-arrives".into()],
                ..Options::default()
            },
        );
        assert!(!result.passed, "a test that hung passed the run: {}", result.render());
        assert_eq!(result.findings.len(), 1, "{}", result.render());
        // Whichever run hit the limit (the change's, or a slow build's at
        // the baseline), it was stopped and said so.
        assert!(result.findings[0].contains("ran past 20 s"), "{}", result.render());
        assert!(result.scanned.contains("0 of 1 killed"), "{}", result.render());
        let _ = fs::remove_dir_all(&root);
        let _ = fs::remove_dir_all(&work);
    }

    /// A test that waits for a sum the canary's change never lets arrive.
    const WAITS_FOR_THE_SUM: &str = "#[test]\nfn waits_for_the_sum() {\n    while fixture::add(2, 2) != 4 {\n        \
             std::thread::sleep(std::time::Duration::from_millis(50));\n    }\n}\n";

    /// A gate whose margin exists only in an optimised build, as the sealed
    /// read ring's floor does (a debug build's open costs ten times as much
    /// and hides the lock the floor is there to catch), is executed in
    /// release when its entry says `release = true` (ledger L-1078). The
    /// fixture's test looks at the sum only where it is optimised: the entry
    /// that runs it in release is killed, and the same entry run in debug
    /// survives, which is why a release-only gate needs the key.
    #[test]
    fn a_release_only_gate_is_executed_in_release() {
        let entries = "\
[[canary]]
name = \"the-sum-is-wrong-where-it-is-optimised\"
gate = \"G4\"
what = \"the sum is a difference, which only an optimised build's test looks at\"
file = \"src/lib.rs\"
old = \"a + b\"
new = \"a - b\"

[[canary.must_fail]]
package = \"fixture\"
test = \"optimised\"
fn = \"adds_where_it_is_optimised\"
expect = \"two and two, optimised\"
release = true
";
        let root = fixture_crate("runner-release", entries);
        write(
            &root,
            "tests/optimised.rs",
            "#[test]\nfn adds_where_it_is_optimised() {\n    if !cfg!(debug_assertions) {\n        \
             assert_eq!(fixture::add(2, 2), 4, \"two and two, optimised\");\n    }\n}\n",
        );
        let work = scratch("runner-release-scratch");
        let run = |root: &Path| {
            gate(
                root,
                &Options {
                    scratch: Some(work.clone()),
                    names: vec!["the-sum-is-wrong-where-it-is-optimised".into()],
                    ..Options::default()
                },
            )
        };
        let result = run(&root);
        assert!(result.passed, "a release-only gate's canary was not executed in release: {}", result.render());
        assert!(result.scanned.contains("1 of 1 killed"), "{}", result.render());

        // The same entry, run in debug: the test never looks, and survives.
        write(&root, "xtask/canaries/fixture.toml", &entries.replace("release = true\n", ""));
        let result = run(&root);
        assert!(!result.passed, "{}", result.render());
        assert!(result.scanned.contains("0 of 1 killed, 1 survived"), "{}", result.render());
        let _ = fs::remove_dir_all(&root);
        let _ = fs::remove_dir_all(&work);
    }

    /// A test that hangs is stopped together with what it started. A server
    /// the test ran, left behind, would run on into every later canary. The
    /// fixture's hanging test first starts a helper process, which writes a
    /// beat to a file until it is stopped: once the run is over, no more
    /// beats may arrive.
    #[test]
    #[allow(clippy::disallowed_methods)]
    fn a_test_that_hangs_is_stopped_with_everything_it_started() {
        let entries = "\
[[canary]]
name = \"the-helper-is-left-running\"
gate = \"G4\"
what = \"the sum is a difference, and the test that waits for it starts a helper first\"
file = \"src/lib.rs\"
old = \"a + b\"
new = \"a - b\"

[[canary.must_fail]]
package = \"fixture\"
test = \"helper\"
fn = \"starts_a_helper_and_waits_for_the_sum\"
timeout_secs = 40
";
        let root = fixture_crate("runner-orphan", entries);
        let beats = scratch("runner-orphan-beats");
        let (beat, stop) = (beats.join("beat"), beats.join("stop"));
        write(
            &root,
            "tests/helper.rs",
            &format!(
                "const BEAT: &str = {beat:?};
const STOP: &str = {stop:?};

#[test]
fn starts_a_helper_and_waits_for_the_sum() {{
    if fixture::add(2, 2) != 4 {{
        std::process::Command::new(std::env::current_exe().unwrap())
            .args([\"beats_until_stopped\", \"--exact\", \"--ignored\"])
            .spawn()
            .unwrap();
        loop {{
            std::thread::sleep(std::time::Duration::from_millis(50));
        }}
    }}
}}

#[test]
#[ignore]
fn beats_until_stopped() {{
    use std::io::Write as _;
    let start = std::time::Instant::now();
    while !std::path::Path::new(STOP).exists() && start.elapsed().as_secs() < 300 {{
        let mut f = std::fs::OpenOptions::new().create(true).append(true).open(BEAT).unwrap();
        f.write_all(b\".\").unwrap();
        drop(f);
        std::thread::sleep(std::time::Duration::from_millis(50));
    }}
}}
",
                beat = beat.to_str().unwrap(),
                stop = stop.to_str().unwrap()
            ),
        );
        let work = scratch("runner-orphan-scratch");
        let result = gate(
            &root,
            &Options {
                scratch: Some(work.clone()),
                names: vec!["the-helper-is-left-running".into()],
                ..Options::default()
            },
        );
        let beaten = || fs::metadata(&beat).map_or(0, |m| m.len());
        let at_the_end = beaten();
        std::thread::sleep(Duration::from_secs(2));
        let later = beaten();
        // Whatever the verdict, the helper stops itself now.
        let _ = fs::write(&stop, "");
        assert!(!result.passed, "a test that hung passed the run: {}", result.render());
        assert!(result.findings[0].contains("ran past 40 s"), "{}", result.render());
        assert!(
            at_the_end > 0,
            "the hanging test never started its helper, so nothing here was checked: {}",
            result.render()
        );
        assert_eq!(at_the_end, later, "a process the hanging test started is still running after the run");
        let _ = fs::remove_dir_all(&root);
        let _ = fs::remove_dir_all(&work);
        let _ = fs::remove_dir_all(&beats);
    }

    /// A run with a budget stops when it is spent instead of being killed
    /// with no verdict by whatever runs it: the test it stopped is named, and
    /// so is every canary it did not reach.
    #[test]
    fn a_run_stops_at_its_budget_and_names_what_it_did_not_run() {
        let entries = format!(
            "\
[[canary]]
name = \"the-sum-never-arrives\"
gate = \"G4\"
what = \"the sum is a difference, which the waiting test waits for in vain\"
file = \"src/lib.rs\"
old = \"a + b\"
new = \"a - b\"

[[canary.must_fail]]
package = \"fixture\"
test = \"wait\"
fn = \"waits_for_the_sum\"

{SUBTRACTS}"
        );
        let root = fixture_crate("runner-budget", &entries);
        write(&root, "tests/wait.rs", WAITS_FOR_THE_SUM);
        let work = scratch("runner-budget-scratch");
        let args: Vec<String> = [
            "--budget",
            "30",
            "--scratch",
            work.to_str().unwrap(),
            "the-sum-never-arrives",
            "addition-subtracts",
        ]
        .iter()
        .map(|s| s.to_string())
        .collect();
        let result = gate(&root, &Options::parse(&args).unwrap());
        assert!(!result.passed, "a run past its budget passed: {}", result.render());
        assert!(
            result.findings.iter().any(|f| f.contains("budget of 30 s")),
            "the run did not say its budget stopped it: {}",
            result.render()
        );
        assert!(
            result.findings.iter().any(|f| f.contains("not run") && f.contains("`addition-subtracts`")),
            "the canary the run did not reach went unnamed: {}",
            result.render()
        );
        let _ = fs::remove_dir_all(&root);
        let _ = fs::remove_dir_all(&work);
    }

    /// A run keeps how long each test took, its build included, so that the
    /// scheduled lane's first run sizes the lane's budgets and the per-test
    /// limit from what it measured rather than from a guess (ledger L-739):
    /// every test it ran, the baseline's and each canary's, is a row of
    /// `logs/times.tsv`, and the verdict names the slowest and the first,
    /// which builds the dependencies from nothing.
    #[test]
    fn a_run_says_how_long_each_test_took_and_names_the_slowest() {
        let root = fixture_crate("runner-times", SUBTRACTS);
        let work = scratch("runner-times-scratch");
        let result = gate(
            &root,
            &Options {
                scratch: Some(work.clone()),
                names: vec!["addition-subtracts".into()],
                ..Options::default()
            },
        );
        assert!(result.passed, "{}", result.render());
        let times = fs::read_to_string(work.join("logs").join("times.tsv")).unwrap_or_default();
        let rows: Vec<Vec<&str>> = times.lines().skip(1).map(|l| l.split('\t').collect()).collect();
        assert_eq!(
            rows.len(),
            2,
            "the run kept no time for each test it ran, the baseline's and the canary's: {times:?}"
        );
        for (row, entry) in rows.iter().zip(["baseline", "addition-subtracts"]) {
            assert_eq!(row.len(), 3, "a row is seconds, entry and test: {times:?}");
            assert!(row[0].parse::<u64>().is_ok(), "a time is whole seconds: {times:?}");
            assert_eq!(row[1], entry, "{times:?}");
            assert!(row[2].contains("two_and_two_make_four"), "a row names its test: {times:?}");
        }
        assert!(
            result.scanned.contains("the slowest test took ")
                && result.scanned.contains("the first, building from nothing, "),
            "the verdict names neither the slowest test nor the first: {}",
            result.render()
        );
        let _ = fs::remove_dir_all(&root);
        let _ = fs::remove_dir_all(&work);
    }

    /// A canary whose test does not pass on the unchanged copy is not a kill:
    /// the test would fail under any change, so its failing under this one
    /// proves nothing about what the canary breaks.
    #[test]
    fn a_canary_whose_test_fails_without_its_change_is_not_a_kill() {
        let entries = "\
[[canary]]
name = \"judged-by-a-broken-test\"
gate = \"G1\"
what = \"the sum is a difference, judged by a test that fails anyway\"
file = \"src/lib.rs\"
old = \"a + b\"
new = \"a - b\"

[[canary.must_fail]]
package = \"fixture\"
test = \"broken\"
fn = \"two_and_two_make_five\"
";
        let root = fixture_crate("runner-unsound", entries);
        write(
            &root,
            "tests/broken.rs",
            "#[test]\nfn two_and_two_make_five() {\n    assert_eq!(fixture::add(2, 2), 5, \"two and two\");\n}\n",
        );
        let work = scratch("runner-unsound-scratch");
        let result = gate(
            &root,
            &Options {
                scratch: Some(work.clone()),
                names: vec!["judged-by-a-broken-test".into()],
                ..Options::default()
            },
        );
        assert!(!result.passed, "a canary whose test fails without its change was counted as a kill: {}", result.render());
        assert_eq!(result.findings.len(), 1, "{}", result.render());
        assert!(result.findings[0].contains("canary `judged-by-a-broken-test`"), "{}", result.render());
        assert!(result.findings[0].contains("does not pass without the change"), "{}", result.render());
        assert!(result.scanned.contains("0 of 1 killed"), "{}", result.render());
        assert!(result.scanned.contains("0 of 1 test(s) pass without a change"), "{}", result.render());
        let _ = fs::remove_dir_all(&root);
        let _ = fs::remove_dir_all(&work);
    }

    /// CI builds with `-D warnings`, so a change that builds here only with a
    /// warning does not build there, and no test judges it. A run started
    /// without the flag would count the same change killed, and pass what the
    /// scheduled lane fails (ledger L-1653): the runner denies warnings in
    /// every probe's build itself, whatever it was started with.
    #[test]
    fn a_change_that_only_warns_does_not_build_as_ci_builds_it() {
        let entries = "\
[[canary]]
name = \"the-sum-is-a-difference-and-a-variable-goes-unused\"
gate = \"G1\"
what = \"the sum is a difference, and the change leaves a variable unused, which only warns\"
file = \"src/lib.rs\"
old = \"    a + b\\n\"
new = \"    let unused = a;\\n    a - b\\n\"

[[canary.must_fail]]
package = \"fixture\"
test = \"arith\"
fn = \"two_and_two_make_four\"
expect = \"two and two\"
";
        let root = fixture_crate("runner-warns", entries);
        let work = scratch("runner-warns-scratch");
        let result = gate(
            &root,
            &Options {
                scratch: Some(work.clone()),
                names: vec!["the-sum-is-a-difference-and-a-variable-goes-unused".into()],
                ..Options::default()
            },
        );
        assert!(
            !result.passed,
            "a change that only warns was counted as a kill, though CI, which builds with -D warnings, \
             does not build it: {}",
            result.render()
        );
        assert_eq!(result.findings.len(), 1, "{}", result.render());
        assert!(result.findings[0].contains("does not build"), "{}", result.render());
        assert!(result.findings[0].contains("unused variable"), "{}", result.render());
        assert!(result.scanned.contains("0 of 1 killed, 0 survived, 1 not judged"), "{}", result.render());
        assert!(result.scanned.contains("1 of 1 test(s) pass without a change"), "{}", result.render());
        let _ = fs::remove_dir_all(&root);
        let _ = fs::remove_dir_all(&work);
    }

    /// The run deletes `tree/`, `target/` and `logs/` in its scratch
    /// directory, so it clears only a directory it made itself, and marks
    /// the ones it makes. A `--scratch` that names another checkout, or a
    /// directory that holds the tree being copied, is refused by name and
    /// nothing in it is touched; a directory it refuses is not made either.
    #[test]
    fn a_scratch_directory_the_runner_did_not_make_is_never_cleared() {
        let opts = |dir: &Path, keep: bool| Options {
            scratch: Some(dir.to_path_buf()),
            names: vec!["addition-subtracts".into()],
            keep,
            ..Options::default()
        };
        let root = fixture_crate("scratch-foreign", SUBTRACTS);

        // Another checkout, with a build of its own and another tool's logs.
        let other = scratch("scratch-foreign-checkout");
        write(&other, "target/debug/build.txt", "another checkout's build");
        write(&other, "logs/today.txt", "another tool's logs");
        let result = gate(&root, &opts(&other, false));
        assert!(!result.passed, "a scratch directory this runner did not make was cleared and used: {}", result.render());
        assert!(result.findings.iter().any(|f| f.contains(".engram-canaries")), "{}", result.render());
        assert!(other.join("target/debug/build.txt").is_file(), "the run deleted a target directory it did not make");
        assert!(other.join("logs/today.txt").is_file(), "the run deleted logs it did not write");
        assert!(!other.join("tree").exists(), "the run copied the tree into a directory it did not make");

        // A directory that holds the tree, as its `tree/`.
        let parent = scratch("scratch-holds-the-tree");
        let inner = parent.join("tree");
        fixture_at(&inner, SUBTRACTS);
        let result = gate(&inner, &opts(&parent, false));
        assert!(!result.passed, "{}", result.render());
        assert!(
            fs::read_to_string(inner.join("src/lib.rs")).ok().as_deref() == Some(FIXTURE_LIB),
            "the run deleted the tree it was to copy"
        );
        assert!(result.findings.iter().any(|f| f.contains("holds the tree it copies")), "{}", result.render());

        // A directory inside the tree, refused before it is made.
        let inside = root.join("scratch-here");
        let result = gate(&root, &opts(&inside, false));
        assert!(!result.passed, "{}", result.render());
        assert!(result.findings.iter().any(|f| f.contains("inside the tree it copies")), "{}", result.render());
        assert!(!inside.exists(), "a scratch directory the run refused was made all the same");

        // A directory this runner made is its own: what a kept run left in
        // it is cleared by the next run, which then passes.
        let made = scratch("scratch-made");
        let kept = gate(&root, &opts(&made, true));
        assert!(kept.passed, "{}", kept.render());
        assert!(made.join(".engram-canaries").is_file(), "the run did not mark the directory it made");
        assert!(made.join("tree").is_dir(), "--keep did not keep the copy");
        let again = gate(&root, &opts(&made, false));
        assert!(again.passed, "a directory the runner made was not reused: {}", again.render());
        assert!(!made.join("tree").exists(), "the copy was left behind");

        for dir in [&root, &other, &parent, &made] {
            let _ = fs::remove_dir_all(dir);
        }
    }

    /// Entries in two registry files, for the selection tests.
    fn in_file(name: &str, gate: &str, file: &str) -> Canary {
        Canary {
            at: format!("{REGISTRY_DIR}/{file}:1"),
            ..canary(name, gate)
        }
    }

    /// A run can be held to part of the registry, so that the scheduled lane
    /// can split it across jobs and a developer can run one gate's entries:
    /// by gate, by registry file, or by shard. Each is read from the command
    /// line, and one that names nothing is refused by name rather than
    /// running nothing, or everything.
    #[test]
    fn a_run_can_be_held_to_a_gate_a_registry_file_or_a_shard() {
        let args: Vec<String> =
            ["--gate", "G4", "--gate", "D3", "--file", "g4.toml", "--shard", "2/3"].iter().map(|s| s.to_string()).collect();
        let opts = Options::parse(&args).unwrap();
        assert_eq!(opts.gates, vec!["G4".to_string(), "D3".to_string()]);
        assert_eq!(opts.files, vec!["g4".to_string()]);
        assert_eq!(opts.shard, Some((2, 3)));
        for bad in [&["--gate", "G13"][..], &["--gate"], &["--file"], &["--shard", "0/3"], &["--shard", "4/3"], &["--shard", "two"], &["--shard"]] {
            let args: Vec<String> = bad.iter().map(|s| s.to_string()).collect();
            let err = Options::parse(&args).unwrap_err();
            assert!(err.contains(bad[0]), "{bad:?}: {err}");
        }

        let all = [
            in_file("a-g1", "G1", "a.toml"),
            in_file("a-g4", "G4", "a.toml"),
            in_file("b-g4", "G4", "b.toml"),
            in_file("b-d3", "D3", "b.toml"),
        ];
        let names = |o: &Options| -> Vec<String> {
            select(&all, o).expect("a selection").into_iter().map(|c| c.name.clone()).collect()
        };
        let by_gate = Options { gates: vec!["G4".into()], ..Options::default() };
        assert_eq!(names(&by_gate), ["a-g4", "b-g4"]);
        let by_file = Options { files: vec!["b".into()], ..Options::default() };
        assert_eq!(names(&by_file), ["b-g4", "b-d3"]);
        let both = Options { gates: vec!["G4".into()], files: vec!["b".into()], ..Options::default() };
        assert_eq!(names(&both), ["b-g4"], "a gate and a file select the entries both name");
        assert_eq!(names(&Options::default()).len(), all.len());
        let nothing = Options { gates: vec!["G7".into()], ..Options::default() };
        assert!(select(&all, &nothing).unwrap_err().contains("G7"));
        let no_file = Options { files: vec!["c".into()], ..Options::default() };
        assert!(select(&all, &no_file).unwrap_err().contains("c.toml"));
    }

    /// A shard is a whole number of registry files, so a job builds the
    /// crates one file's entries change together; the shards of a registry
    /// hold every entry once, in its order, and are balanced by entries.
    #[test]
    fn the_shards_of_a_registry_hold_every_entry_once_and_each_file_whole() {
        let mut all = Vec::new();
        for (file, count) in [("a.toml", 5), ("b.toml", 1), ("c.toml", 3), ("d.toml", 3), ("e.toml", 2)] {
            for k in 0..count {
                all.push(in_file(&format!("{}-{k}", &file[..1]), "G4", file));
            }
        }
        for n in 1..=6 {
            let shards: Vec<Vec<&Canary>> = (1..=n)
                .map(|k| select(&all, &Options { shard: Some((k, n)), ..Options::default() }).unwrap_or_default())
                .collect();
            let mut seen: Vec<&str> = shards.iter().flatten().map(|c| c.name.as_str()).collect();
            assert_eq!(seen.len(), all.len(), "{n} shards: an entry is in none or in two");
            seen.sort_unstable();
            seen.dedup();
            assert_eq!(seen.len(), all.len(), "{n} shards: an entry is in two");
            for shard in &shards {
                let order: Vec<usize> = shard.iter().map(|c| all.iter().position(|a| a.name == c.name).unwrap()).collect();
                assert!(order.windows(2).all(|w| w[0] < w[1]), "{n} shards: a shard reorders the registry");
                for c in shard.iter() {
                    let file = registry_file(c);
                    assert!(
                        shards.iter().filter(|s| s.iter().any(|d| registry_file(d) == file)).count() == 1,
                        "{n} shards: {file} is split"
                    );
                }
            }
            let sizes: Vec<usize> = shards.iter().map(Vec::len).collect();
            let (most, least) = (sizes.iter().max().unwrap(), sizes.iter().min().unwrap());
            assert!(most - least <= 5, "{n} shards are not balanced by entries: {sizes:?}");
        }
        // Three shards of these files, the largest placed first, each on the
        // shard holding fewest so far: a's 5; c's 3 and then e's 2; d's 3
        // and then b's 1.
        let sizes: Vec<usize> = (1..=3)
            .map(|k| select(&all, &Options { shard: Some((k, 3)), ..Options::default() }).unwrap().len())
            .collect();
        assert_eq!(sizes, [5, 5, 4]);
    }

    /// A part of the registry is held to no gate's coverage: the every-gate
    /// check is the full run's, and `--check`'s with no selection. A run of
    /// one shard of a registry missing a gate passes, and the same registry
    /// checked whole does not.
    #[test]
    fn a_part_of_the_registry_is_run_without_the_every_gate_check() {
        let root = scratch("registry-part");
        write(&root, "src/lib.rs", "pub fn add(a: u32, b: u32) -> u32 {\n    a + b\n}\n");
        write(
            &root,
            "xtask/canaries/one.toml",
            "[[canary]]\nname = \"c-g1\"\ngate = \"G1\"\nwhat = \"x\"\nfile = \"src/lib.rs\"\n\
             old = \"a + b\"\nnew = \"a - b\"\n[[canary.must_fail]]\npackage = \"fixture\"\n\
             test = \"arith\"\nfn = \"adds\"\n",
        );
        for args in [&["--check", "--file", "one"][..], &["--check", "--gate", "G1"], &["--check", "--shard", "1/1"]] {
            let args: Vec<String> = args.iter().map(|s| s.to_string()).collect();
            let part = gate(&root, &Options::parse(&args).unwrap());
            assert!(part.passed, "{args:?}: {}", part.render());
            assert!(part.scanned.contains("1 of 1 selected"), "{args:?}: {}", part.render());
        }
        let whole = gate(&root, &Options { check_only: true, ..Options::default() });
        assert!(!whole.passed, "{}", whole.render());
        let none = gate(&root, &Options::parse(&["--check".to_string(), "--gate".to_string(), "G2".to_string()]).unwrap());
        assert!(!none.passed, "a gate no entry is for selected nothing and passed: {}", none.render());
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn the_command_line_is_read_and_a_wrong_option_refused() {
        let args: Vec<String> = ["--check", "--scratch", "d", "a", "--keep", "b"].iter().map(|s| s.to_string()).collect();
        assert_eq!(
            Options::parse(&args).unwrap(),
            Options {
                check_only: true,
                keep: true,
                scratch: Some(PathBuf::from("d")),
                names: vec!["a".into(), "b".into()],
                ..Options::default()
            }
        );
        let args: Vec<String> = ["--uncovered-ok", "--budget", "600"].iter().map(|s| s.to_string()).collect();
        assert_eq!(
            Options::parse(&args).unwrap(),
            Options { uncovered_ok: true, budget_secs: Some(600), ..Options::default() }
        );
        assert!(Options::parse(&["--scratch".to_string()]).is_err());
        assert!(Options::parse(&["--chek".to_string()]).unwrap_err().contains("--chek"));
        for bad in ["0", "-5", "ten", "1.5"] {
            let err = Options::parse(&["--budget".to_string(), bad.to_string()]).unwrap_err();
            assert!(err.contains(&format!("`--budget {bad}`")), "{err}");
        }
        assert!(Options::parse(&["--budget".to_string()]).is_err());
    }

    /// A kill is reported by the lines that say why its test failed: the
    /// panic and its message, not whatever the test printed before it.
    #[test]
    fn a_kill_is_reported_by_the_lines_that_say_why_its_test_failed() {
        let p = test_probe("two_and_two_make_four", None);
        let chatty = FAILED.replace(
            "---- two_and_two_make_four stdout ----\n",
            "---- two_and_two_make_four stdout ----\ncopied 4 file(s)\nbaseline passes\n\
             canary KILLED\n    left: 0\n",
        );
        let j = judge(&p, &chatty, false);
        assert!(kills(&j), "{j:?}");
        assert_eq!(
            j.lines().first().map(String::as_str),
            Some("thread 'two_and_two_make_four' panicked at tests/arith.rs:3:5:"),
            "a kill was reported by what its test printed, not by why it failed: {j:?}"
        );
        assert_eq!(j.lines()[1], "assertion `left == right` failed: two and two");
    }

    /// Run directly rather than through `cargo xtask`, the runner has neither
    /// `CARGO` nor `RUSTUP_TOOLCHAIN`, and the cargo that built it calls the
    /// `rustc` on the PATH: rustup's proxy, which in a registry crate's
    /// directory finds no `rust-toolchain.toml` and resolves the machine's
    /// default toolchain (ledger L-753: a run began syncing `stable`, and every
    /// baseline came back unbuilt). Each probe's build is given the toolchain
    /// of the cargo that runs it, and a cargo whose toolchain cannot be told
    /// is refused by name.
    #[test]
    fn a_probe_builds_with_the_toolchain_of_the_cargo_that_runs_it() {
        let home = scratch("probe-toolchain");
        let toolchain = "1.95.0-x86_64-pc-windows-msvc";
        let bin = home.join("toolchains").join(toolchain).join("bin");
        let exe = std::env::consts::EXE_SUFFIX;
        let (cargo, rustc) = (bin.join(format!("cargo{exe}")), bin.join(format!("rustc{exe}")));
        write(&home, &format!("toolchains/{toolchain}/bin/cargo{exe}"), "");
        write(&home, &format!("toolchains/{toolchain}/bin/rustc{exe}"), "");
        let p = test_probe("two_and_two_make_four", None);
        let given = |cmd: &Command, key: &str| {
            cmd.get_envs()
                .find(|(k, _)| *k == key)
                .and_then(|(_, v)| v.map(std::ffi::OsStr::to_os_string))
        };

        // Run directly: nothing in the environment says which toolchain.
        let direct = |_: &str| None;
        let cmd = probe_command(&p, &home, &home.join("target"), &cargo, &direct)
            .expect("a cargo in a rustup toolchain directory runs its probes");
        assert_eq!(
            given(&cmd, "RUSTUP_TOOLCHAIN"),
            Some(toolchain.into()),
            "the probe's cargo was given no toolchain, so every crate it builds outside the tree \
             compiles with the machine's default"
        );
        assert_eq!(given(&cmd, "RUSTC"), Some(rustc.clone().into_os_string()), "the probe's cargo was not given the rustc beside it");

        // Run through cargo: the toolchain rustup chose is the one kept.
        let through = |k: &str| (k == "RUSTUP_TOOLCHAIN").then(|| std::ffi::OsString::from("1.95.0"));
        let cmd = probe_command(&p, &home, &home.join("target"), &cargo, &through).expect("through cargo");
        assert_eq!(given(&cmd, "RUSTUP_TOOLCHAIN"), Some("1.95.0".into()));

        // A cargo in no toolchain directory, with no rustc beside it.
        write(&home, &format!("loose/cargo{exe}"), "");
        let refused = probe_command(&p, &home, &home.join("target"), &home.join("loose").join(format!("cargo{exe}")), &direct)
            .expect_err("a cargo whose toolchain cannot be told ran a probe");
        assert!(refused.contains("cannot be told"), "{refused}");
        let _ = fs::remove_dir_all(&home);
    }

    /// Each probe's build denies warnings, after the flags the runner's
    /// environment gives it, whether or not those hold `-D warnings`: a run
    /// started by hand judges a change as CI's does (ledger L-1653). Cargo
    /// takes `CARGO_ENCODED_RUSTFLAGS` over `RUSTFLAGS` whenever it is set,
    /// empty or not, so the flag goes there when it is.
    #[test]
    fn a_probe_is_built_with_warnings_denied_whatever_its_environment_holds() {
        let p = test_probe("two_and_two_make_four", None);
        let flags = |vars: &[(&str, &str)]| {
            let var = |k: &str| {
                if k == "RUSTUP_TOOLCHAIN" {
                    return Some(std::ffi::OsString::from("1.95.0"));
                }
                vars.iter().find(|(name, _)| *name == k).map(|(_, v)| std::ffi::OsString::from(v))
            };
            let cmd = probe_command(&p, Path::new("tree"), Path::new("target"), Path::new("cargo"), &var)
                .expect("a probe's command, its toolchain named");
            let given = |key: &str| {
                cmd.get_envs()
                    .find(|(k, _)| *k == key)
                    .and_then(|(_, v)| v.map(|v| v.to_string_lossy().into_owned()))
            };
            (given("RUSTFLAGS"), given("CARGO_ENCODED_RUSTFLAGS"))
        };
        assert_eq!(
            flags(&[]).0.as_deref(),
            Some("-D warnings"),
            "a probe's build was not held to -D warnings, so a change that only warns is killed here and \
             does not build in CI"
        );
        assert_eq!(
            flags(&[("RUSTFLAGS", "--cfg engram_probe")]),
            (Some("--cfg engram_probe -D warnings".into()), None),
            "the flags the runner was given were dropped, or warnings not denied after them"
        );
        assert_eq!(
            flags(&[("CARGO_ENCODED_RUSTFLAGS", "--cfg\x1fengram_probe"), ("RUSTFLAGS", "--cfg other")]),
            (None, Some("--cfg\x1fengram_probe\x1f-D\x1fwarnings".into())),
            "cargo reads CARGO_ENCODED_RUSTFLAGS before RUSTFLAGS, so warnings must be denied there"
        );
        assert_eq!(flags(&[("CARGO_ENCODED_RUSTFLAGS", "")]), (None, Some("-D\x1fwarnings".into())));
    }

    /// Off Windows a test that hangs is stopped with every process under
    /// cargo, found from the process table: the children of each process
    /// found, until a read finds no more.
    #[test]
    fn the_processes_under_a_hung_test_are_read_from_the_process_table() {
        let table = "    1     0\n  100     1\n  101   100\n  102   101\n  200     1\n  103   100\nPID PPID\n";
        assert_eq!(children(table, &BTreeSet::from([100])), BTreeSet::from([101, 103]));
        assert_eq!(
            children(table, &BTreeSet::from([100, 101, 103])),
            BTreeSet::from([101, 102, 103])
        );
        assert!(children(table, &BTreeSet::from([102])).is_empty());
    }
}
