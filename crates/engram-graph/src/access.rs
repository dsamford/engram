//! Authorization below the statement (security milestone §4.5, step 9).
//!
//! The session hands a statement an [`AccessScope`]: the labels and
//! relationship types whose entities it may see, and the properties it may not
//! read. Unrestricted — the common case — it hands nothing, and nothing here
//! runs.
//!
//! **Rows, at binding.** A node or relationship the scope hides is not a row
//! the statement can bind, whichever index, scan or planner would have found
//! it. Before the statement runs, every pattern it matches — in `MATCH`,
//! `OPTIONAL MATCH`, pattern predicates and comprehensions, `EXISTS` and
//! `COUNT` bodies, and `CALL` bodies — is given a path of its own and the
//! condition that every node and relationship on it is visible. That covers the
//! anonymous elements and the intermediate nodes of a variable-length hop,
//! which a condition on named variables would not. Visibility is never
//! inferred from which index answered: SF10 #1 showed a label-scoped index
//! holding other labels' rows. What cannot be held to that condition is
//! refused by name in a restricted session: `shortestPath` (the shortest path
//! through hidden nodes is not the shortest visible one), `MERGE` (it would
//! create a duplicate of a hidden node), `DETACH DELETE` (it would delete
//! relationships to hidden nodes), procedures (they return entities no pattern
//! bound) but one that acts on the whole server (`engram.checkpoint`, the
//! snapshot list, pin and release), which returns nothing of the graph,
//! `engram.snapshot.run`, whose statement is held to the scope as it runs, and
//! the exports and the two listings of the properties held, which hold each
//! entity they read to the scope themselves (`Graph::export_scope`,
//! `schema_properties`), writes of a label or type the session could not
//! then see, and an entity passed as a parameter (no pattern bound that
//! either; see `hold_params`).
//!
//! **Properties, split by position** — the one split where neither branch is a
//! lie:
//!
//! - in the statement's final `RETURN`, a denied property reads as **absent**:
//!   `n.salary` is `null`, and `RETURN n` carries no `salary`
//!   (the `materialise` module drops it from every value built);
//! - anywhere else — a filter, `ORDER BY`, an aggregate, `WITH`, `UNWIND`, an
//!   inline property map, a write, a property named by a computed key — it is
//!   **refused by name**. Nulling a filter's input would not hide the value; it
//!   would answer wrongly. `WHERE n.salary > 100000` returning nothing says
//!   nobody earns that.
//!
//! **Procedures, by what they declare** (remediation plan M10). A procedure
//! reads properties no expression of the statement spells: an algorithm's
//! configuration names the weight it reads and the property it writes, and a
//! full-text or vector query reads what its index covers. Each catalogue entry
//! declares which ([`engram_proc::PropertyReads`]), and a call naming a
//! property the statement may not read — in its configuration, or through a
//! cached result computed from one — is refused by name (`hold_call`,
//! `hold_result`). An entry that declares nothing is refused to any scoped
//! statement (`hold_procedure`).
//!
//! **The schema, as the statement sees the graph.** The schema listings leave
//! out what names a label, type or property the statement cannot see
//! (`sees_schema`), and every statement naming such an index or constraint —
//! a query over one, among them one covering a property the statement may not
//! read, or a drop — answers it as one that does not exist (`sees_index`,
//! `sees_constraint`). A declaration over such a label, type or property is
//! refused by name before it reads anything (`hold_schema`); one under the
//! name of a hidden entry is answered as a name already taken. A statement
//! that sees only some labels or types declares no constraint at all: a
//! constraint's build reads the rows it cannot see, and its answer says
//! something about them.
//!
//! **Writes, at the mutation primitives** (remediation plan H3). The session
//! also hands a statement a [`WriteScope`]: the labels and relationship types
//! whose entities it may write, the properties it may not, and whether it may
//! delete. The rewrite cannot hold a write — it can only filter rows, and a
//! filtered write is a silently dropped `SET` — so every graph mutation
//! primitive (create a node or a relationship, set or remove a property, add
//! or remove a label, delete a node or a relationship) asks
//! `authorize_write` before it touches a row, whichever planner, procedure
//! or caller reached it. In a session that sees only some labels or types, the
//! target must be one it can see as well. A refusal is `Forbidden`, naming the
//! label, type or property, and the statement it is part of fails whole —
//! never a skipped row. Unrestricted, the check is one thread-local read.

use std::cell::{Cell, RefCell};
use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use engram_cypher::ast::{ListPredicateKind, MapProjectionItem};
use engram_cypher::stmt::{
    Clause, MatchPaths, PathPattern, PathSelector, PathSight, PathStep, Pattern, Projection, Query, RemoveItem, SetItem,
    SingleQuery, SubqueryBody,
};
use engram_cypher::{Expr, Value};
use engram_observe::{Canary, Gate, Registration, Subsystem, counted, sometimes};

use crate::Graph;
use crate::interp::RunError;

// ─── The scope ──────────────────────────────────────────────────────────────

/// Which labels, or relationship types, a statement may see.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Visibility {
    /// `Some` — only entities with at least one of these; `None` — any.
    pub only: Option<BTreeSet<String>>,
    /// Never an entity with any of these, whatever else it has.
    pub hidden: BTreeSet<String>,
}

impl Visibility {
    /// Everything.
    pub fn all() -> Visibility {
        Visibility::default()
    }

    /// Whether it hides nothing.
    pub fn is_all(&self) -> bool {
        self.only.is_none() && self.hidden.is_empty()
    }

    /// Whether an entity with `names` is visible.
    pub fn sees(&self, names: &[String]) -> bool {
        self.only.as_ref().is_none_or(|o| names.iter().any(|n| o.contains(n)))
            && !names.iter().any(|n| self.hidden.contains(n))
    }
}

/// What one statement may see of its graph. Built by the session from its
/// policy, per statement.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct AccessScope {
    /// The labels whose nodes it may see.
    pub labels: Visibility,
    /// The relationship types it may see.
    pub types: Visibility,
    /// The properties it may not read, on nodes and relationships alike.
    pub denied_props: BTreeSet<String>,
}

impl AccessScope {
    /// A scope that restricts nothing.
    pub fn unrestricted() -> AccessScope {
        AccessScope::default()
    }

    /// Whether it restricts nothing.
    pub fn is_unrestricted(&self) -> bool {
        self.labels.is_all() && self.types.is_all() && self.denied_props.is_empty()
    }

    fn rows_restricted(&self) -> bool {
        !self.labels.is_all() || !self.types.is_all()
    }
}

/// What one statement may write of its graph (remediation plan H3). Built by
/// the session from its policy, per statement; the write choke point
/// (`authorize_write`) holds every mutation primitive to it. `Default` —
/// the whole graph, deletes included.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WriteScope {
    /// The labels whose nodes it may write: create, set, label or remove.
    /// A label hidden here keeps its nodes from being deleted too.
    pub labels: Visibility,
    /// The relationship types it may write; a hidden one is not deleted
    /// either.
    pub types: Visibility,
    /// The properties it may not set, remove or create, on nodes and
    /// relationships alike.
    pub denied_props: BTreeSet<String>,
    /// Whether it may delete at all — DELETE on the graph, which is granted
    /// on nothing smaller. What it deletes is then held by the labels and
    /// types it denies, not by the ones it names.
    pub may_delete: bool,
}

impl Default for WriteScope {
    fn default() -> Self {
        WriteScope {
            labels: Visibility::all(),
            types: Visibility::all(),
            denied_props: BTreeSet::new(),
            may_delete: true,
        }
    }
}

impl WriteScope {
    /// A scope that restricts nothing.
    pub fn unrestricted() -> WriteScope {
        WriteScope::default()
    }

    /// Whether it restricts nothing.
    pub fn is_unrestricted(&self) -> bool {
        *self == WriteScope::default()
    }
}

/// [`CHECKS`] bit: the read scope restricts rows, so a write's target must
/// be one the statement can see.
const CHECK_VISIBLE: u8 = 1;
/// [`CHECKS`] bit: a write scope is installed.
const CHECK_WRITE: u8 = 2;
/// [`CHECKS`] bit: that write scope names labels or relationship types, so a
/// write's target must be read to be decided.
const CHECK_ENTITY: u8 = 4;

thread_local! {
    /// The running statement's scope; `None` — unrestricted.
    static SCOPE: RefCell<Option<Arc<AccessScope>>> = const { RefCell::new(None) };
    /// Whether that scope denies any property — the one flag the
    /// materialisation site reads on every value.
    static STRIPS: Cell<bool> = const { Cell::new(false) };
    /// The running statement's write scope; `None` — unrestricted.
    static WRITE: RefCell<Option<Arc<WriteScope>>> = const { RefCell::new(None) };
    /// Which write checks are due ([`CHECK_VISIBLE`], [`CHECK_WRITE`]) — the
    /// one flag every mutation primitive reads, so an unrestricted write
    /// costs one thread-local read (budget RP1).
    static CHECKS: Cell<u8> = const { Cell::new(0) };
}

/// Run `f` as a statement under `scope`. An unrestricted scope, or `None`,
/// installs nothing. The previous scope is restored however `f` ends.
pub fn with_access<R>(scope: Option<Arc<AccessScope>>, f: impl FnOnce() -> R) -> R {
    struct Restore(Option<(Option<Arc<AccessScope>>, bool, u8)>);
    impl Drop for Restore {
        fn drop(&mut self) {
            if let Some((scope, strips, checks)) = self.0.take() {
                SCOPE.with(|c| *c.borrow_mut() = scope);
                STRIPS.with(|c| c.set(strips));
                CHECKS.with(|c| c.set(checks));
                installed();
            }
        }
    }
    let scope = scope.filter(|s| !s.is_unrestricted());
    let strips = scope.as_ref().is_some_and(|s| !s.denied_props.is_empty());
    let visible = if scope.as_ref().is_some_and(|s| s.rows_restricted()) { CHECK_VISIBLE } else { 0 };
    let checks = CHECKS.with(Cell::get);
    let prev = (SCOPE.with(|c| c.replace(scope)), STRIPS.with(|c| c.replace(strips)), checks);
    CHECKS.with(|c| c.set((checks & !CHECK_VISIBLE) | visible));
    installed();
    let _restore = Restore(Some(prev));
    f()
}

/// Run `f` as a statement under the write scope `scope`. An unrestricted
/// scope, or `None`, installs nothing. The previous one is restored however
/// `f` ends.
pub fn with_write_scope<R>(scope: Option<Arc<WriteScope>>, f: impl FnOnce() -> R) -> R {
    struct Restore(Option<(Option<Arc<WriteScope>>, u8)>);
    impl Drop for Restore {
        fn drop(&mut self) {
            if let Some((scope, checks)) = self.0.take() {
                WRITE.with(|c| *c.borrow_mut() = scope);
                CHECKS.with(|c| c.set(checks));
                installed();
            }
        }
    }
    let scope = scope.filter(|s| !s.is_unrestricted());
    let write = match &scope {
        None => 0,
        Some(s) if s.labels.is_all() && s.types.is_all() => CHECK_WRITE,
        Some(_) => CHECK_WRITE | CHECK_ENTITY,
    };
    let checks = CHECKS.with(Cell::get);
    let prev = (WRITE.with(|c| c.replace(scope)), checks);
    CHECKS.with(|c| c.set((checks & !(CHECK_WRITE | CHECK_ENTITY)) | write));
    installed();
    let _restore = Restore(Some(prev));
    f()
}

/// The running statement's scope, if it restricts anything.
pub(crate) fn current() -> Option<Arc<AccessScope>> {
    SCOPE.with(|c| c.borrow().clone())
}

/// Whether the running statement's read scope shows the property `key`. A
/// write that removed a property is counted only where it does (ledger
/// L-2371): the count of a removal says the property was there, which a
/// session that may not read it is not told (remediation plan M8).
pub(crate) fn shows_prop(key: &str) -> bool {
    SCOPE.with(|c| c.borrow().as_ref().is_none_or(|s| !s.denied_props.contains(key)))
}

/// The running statement's write scope, if it restricts anything.
pub(crate) fn current_write() -> Option<Arc<WriteScope>> {
    WRITE.with(|c| c.borrow().clone())
}

// ─── The write choke point ──────────────────────────────────────────────────

/// Whether a mutation primitive must ask [`authorize_write`] — the one
/// thread-local read an unrestricted write pays.
#[inline]
pub(crate) fn writes_checked() -> bool {
    CHECKS.with(Cell::get) != 0
}

/// Whether a write's target must be one the statement can see — the read
/// scope restricts rows — so a primitive must read the labels of a
/// relationship's two ends.
pub(crate) fn ends_checked() -> bool {
    CHECKS.with(Cell::get) & CHECK_VISIBLE != 0
}

/// Whether a write's target — a node's labels, a relationship's type — is
/// asked about at all: the read scope restricts rows, or the write scope
/// names labels or types. A scope that denies only properties decides a
/// write by its key alone, and the primitive reads nothing more for it.
pub(crate) fn target_checked() -> bool {
    CHECKS.with(Cell::get) & (CHECK_VISIBLE | CHECK_ENTITY) != 0
}

/// How the write choke point names the tokens a stored target carries: the
/// graph's own dictionary. A primitive hands the choke point the store's
/// label and type tokens, never names, and each token is named at most once
/// per statement ([`Memo`]) rather than once per row (budget RP1).
pub(crate) trait TokenNames {
    /// Which dictionary the tokens are in: a graph's id, never reused.
    fn dictionary(&self) -> u64;
    /// The name of label token `token`.
    fn label_name(&self, token: u32) -> Result<String, crate::GraphError>;
    /// The name of relationship type token `token`.
    fn type_name(&self, token: u32) -> Result<String, crate::GraphError>;
    /// The name of property token `token`: what a `COMMIT` that decides its
    /// transaction's writes again names a property it changed by
    /// ([`Recheck`]).
    fn prop_name(&self, token: u32) -> Result<String, crate::GraphError>;
}

/// The entity a mutation primitive acts on, as the store holds it — never as
/// a value claims it.
pub(crate) enum Target {
    /// Not read: no installed scope asks about a target's labels or type
    /// ([`target_checked`] false), so the write is decided by its property or
    /// its delete alone.
    Unread,
    /// A node, and its labels' tokens.
    Node {
        /// Its labels.
        labels: Vec<u32>,
    },
    /// A relationship, its type's token, and the label tokens of its two ends
    /// when [`ends_checked`] asked for them.
    Rel {
        /// Its type.
        rel_type: u32,
        /// Its start and end nodes' labels.
        ends: Option<[Vec<u32>; 2]>,
    },
}

/// What a mutation primitive is about to do.
pub(crate) enum WriteOp<'a> {
    /// Create a node with these labels and properties.
    CreateNode {
        /// Its labels.
        labels: &'a [String],
        /// Its properties.
        props: &'a BTreeMap<String, Value>,
    },
    /// Create a relationship of this type between two nodes.
    CreateRel {
        /// Its type.
        rel_type: &'a str,
        /// Its start and end nodes' label tokens, when [`ends_checked`].
        ends: Option<[Vec<u32>; 2]>,
        /// Its properties.
        props: &'a BTreeMap<String, Value>,
    },
    /// Set or remove one property of a node or a relationship.
    SetProp {
        /// On what.
        target: &'a Target,
        /// The property.
        key: &'a str,
    },
    /// Add labels to a node.
    AddLabels {
        /// The node.
        target: &'a Target,
        /// The labels it gains.
        labels: &'a [String],
    },
    /// Remove labels from a node.
    RemoveLabels {
        /// The node.
        target: &'a Target,
        /// The labels it loses.
        labels: &'a [String],
    },
    /// Delete a node or a relationship.
    Delete {
        /// What.
        target: &'a Target,
    },
}

// A verdict: what the installed scopes say of one label or relationship type,
// as bits. An entity's are the OR of its labels', so "one of the labels it may
// write, and none it may not" is two bit tests however many labels it has.
/// The read scope hides it.
const READ_HIDES: u8 = 1;
/// The read scope's `only` names it.
const READ_NAMES: u8 = 2;
/// The write scope denies it.
const WRITE_HIDES: u8 = 4;
/// The write scope's `only` names it.
const WRITE_NAMES: u8 = 8;

/// The scopes a write is held to: the read scope when it restricts rows, and
/// the write scope.
#[derive(Clone, Copy)]
struct Scopes<'a> {
    read: Option<&'a AccessScope>,
    write: Option<&'a WriteScope>,
}

impl Scopes<'_> {
    /// The verdict on one label (`label`) or relationship type named `name`.
    fn bits(&self, label: bool, name: &str) -> u8 {
        let of = |v: &Visibility, hides: u8, names: u8| {
            let mut b = 0;
            if v.hidden.contains(name) {
                b |= hides;
            }
            if v.only.as_ref().is_some_and(|o| o.contains(name)) {
                b |= names;
            }
            b
        };
        self.read.map_or(0, |r| of(if label { &r.labels } else { &r.types }, READ_HIDES, READ_NAMES))
            | self.write.map_or(0, |w| of(if label { &w.labels } else { &w.types }, WRITE_HIDES, WRITE_NAMES))
    }

    /// The verdict on an entity with these label names.
    fn names_bits(&self, labels: &[String]) -> u8 {
        labels.iter().fold(0, |b, l| b | self.bits(true, l))
    }
}

/// Whether an entity whose verdict is `bits` is one `v` lets through — the
/// verdict form of [`Visibility::sees`]: none of what it hides, and one of
/// what it names if it names some.
fn passes(v: &Visibility, bits: u8, hides: u8, names: u8) -> bool {
    bits & hides == 0 && (v.only.is_none() || bits & names != 0)
}

/// Every token one statement's writes have met, with its name and its
/// verdict under the scopes installed when it was met. A token names one
/// label or type for ever, so the memo holds while the scopes do: any
/// installation of a scope, or restoring one, starts it afresh ([`INSTALLS`]).
struct Memo {
    /// The installation it was filled under.
    install: u64,
    /// The dictionary its tokens are in ([`TokenNames::dictionary`]).
    dictionary: u64,
    /// Label tokens: name and verdict.
    labels: BTreeMap<u32, (String, u8)>,
    /// Relationship type tokens: name and verdict.
    types: BTreeMap<u32, (String, u8)>,
}

thread_local! {
    /// Bumped by every installation or restoration of a scope, so a memo
    /// filled under one scope is never read under another.
    static INSTALLS: Cell<u64> = const { Cell::new(0) };
    /// The running statement's memo ([`Memo`]).
    static MEMO: RefCell<Memo> = const {
        RefCell::new(Memo { install: 0, dictionary: 0, labels: BTreeMap::new(), types: BTreeMap::new() })
    };
}

/// A scope was installed or restored: every verdict met so far is stale.
fn installed() {
    INSTALLS.with(|c| c.set(c.get().wrapping_add(1)));
}

impl Memo {
    /// The verdict on token `t`, named through `names` the first time.
    fn token(&mut self, s: Scopes<'_>, names: &dyn TokenNames, label: bool, t: u32) -> Result<u8, crate::GraphError> {
        let map = if label { &mut self.labels } else { &mut self.types };
        if let Some((_, b)) = map.get(&t) {
            return Ok(*b);
        }
        let name = if label { names.label_name(t)? } else { names.type_name(t)? };
        let b = s.bits(label, &name);
        map.insert(t, (name, b));
        Ok(b)
    }

    /// The verdict on a node with label tokens `ts`.
    fn node(&mut self, s: Scopes<'_>, names: &dyn TokenNames, ts: &[u32]) -> Result<u8, crate::GraphError> {
        let mut b = 0;
        for t in ts {
            b |= self.token(s, names, true, *t)?;
        }
        Ok(b)
    }

    /// The names of label tokens `ts`, each met already.
    fn names(&self, ts: &[u32]) -> Vec<String> {
        ts.iter().filter_map(|t| self.labels.get(t).map(|(n, _)| n.clone())).collect()
    }

    /// The name of relationship type token `t`, met already.
    fn type_named(&self, t: u32) -> String {
        self.types.get(&t).map(|(n, _)| n.clone()).unwrap_or_default()
    }
}

fn write_refused(what: String) -> crate::GraphError {
    counted!("access.writes refused");
    sometimes!("access.a write the session's scope does not cover was refused", true);
    crate::GraphError::Forbidden(what)
}

/// A node with `labels`, as a refusal names it.
fn node_named(labels: &[String]) -> String {
    match labels {
        [] => "a node with no label".into(),
        [l] => format!("a node labelled `{l}`"),
        ls => format!("a node labelled {}", ls.iter().map(|l| format!("`{l}`")).collect::<Vec<_>>().join(", ")),
    }
}

/// Why the write scope `v` keeps a node with `labels` out, which [`passes`]
/// said it does: the label it denies, or the labels it names.
fn node_unwritable(v: &Visibility, labels: &[String]) -> crate::GraphError {
    if let Some(l) = labels.iter().find(|l| v.hidden.contains(*l)) {
        return write_refused(format!("this session may not WRITE nodes labelled `{l}`"));
    }
    let only = v.only.as_ref().map_or_else(Vec::new, |o| o.iter().map(|l| format!("`{l}`")).collect());
    write_refused(format!(
        "this session may not WRITE {}: it may write only nodes labelled {}",
        node_named(labels),
        if only.is_empty() { "nothing".to_string() } else { only.join(", ") }
    ))
}

fn type_unwritable(rel_type: &str) -> crate::GraphError {
    write_refused(format!("this session may not WRITE relationships of type `{rel_type}`"))
}

fn prop_writable(w: &WriteScope, key: &str) -> Result<(), crate::GraphError> {
    if w.denied_props.contains(key) {
        Err(write_refused(format!("this session may not WRITE the property `{key}`")))
    } else {
        Ok(())
    }
}

/// Every property `props` sets, as `w` lets a write create it.
fn props_writable(w: &WriteScope, props: &BTreeMap<String, Value>) -> Result<(), crate::GraphError> {
    for (k, v) in props {
        if !matches!(v, Value::Null) {
            prop_writable(w, k)?;
        }
    }
    Ok(())
}

/// A target the read scope hides from the statement.
fn unseen(what: &str) -> crate::GraphError {
    write_refused(format!(
        "this session may not WRITE a {what} it cannot see: a hidden entity is not there to write, \
         whatever named its id"
    ))
}

/// Whether the read scope `r` lets a write see a relationship of type verdict
/// `type_bits` whose ends, when read, have label verdicts `ends`.
fn rel_seen(r: &AccessScope, type_bits: u8, ends: Option<[u8; 2]>) -> bool {
    passes(&r.types, type_bits, READ_HIDES, READ_NAMES)
        && ends.is_none_or(|[a, b]| {
            passes(&r.labels, a, READ_HIDES, READ_NAMES) && passes(&r.labels, b, READ_HIDES, READ_NAMES)
        })
}

/// The write choke point: hold what a mutation primitive is about to do to
/// the running statement's scopes, before it touches a row. With neither
/// installed — [`writes_checked`] false — the primitive does not ask.
///
/// - In a session that sees only some labels or types, the target must be one
///   it can see — a node or relationship reached by id, a value a caller
///   built, is not there — and what it creates must be one it could then see.
/// - Under a write scope, the target's labels or type must be writable, the
///   property not denied, and a delete permitted. A label added or removed is
///   written too, and so is the node it leaves behind.
///
/// A target comes as the store's tokens, decided by the verdict each token
/// was given the first time the statement met it ([`Memo`]), and named only
/// in a refusal. A refusal is [`crate::GraphError::Forbidden`], naming the
/// label, type or property. Every primitive calls this, and a hygiene rule
/// holds the store-level mutation calls to the primitives that do.
///
/// Nothing is noted for the transaction's `COMMIT`: a `COMMIT` under scopes
/// that changed since decides again what the transaction's buffered writes
/// change, read from the writes themselves ([`Recheck`]), so a write held to
/// no scope costs the one thread-local read (budget RP1).
pub(crate) fn authorize_write(op: WriteOp<'_>, names: &dyn TokenNames) -> Result<(), crate::GraphError> {
    counted!("access.writes held to a scope");
    let install = INSTALLS.with(Cell::get);
    SCOPE.with(|r| {
        WRITE.with(|w| {
            MEMO.with(|m| {
                let (read, write, mut memo) = (r.borrow(), w.borrow(), m.borrow_mut());
                if memo.install != install || memo.dictionary != names.dictionary() {
                    memo.install = install;
                    memo.dictionary = names.dictionary();
                    memo.labels.clear();
                    memo.types.clear();
                }
                let s = Scopes { read: read.as_deref().filter(|s| s.rows_restricted()), write: write.as_deref() };
                decide(&op, s, &mut memo, names)
            })
        })
    })
}

/// [`authorize_write`]'s decision, under the scopes `s`.
fn decide(op: &WriteOp<'_>, s: Scopes<'_>, m: &mut Memo, names: &dyn TokenNames) -> Result<(), crate::GraphError> {
    // A target left unread is decided by nothing about it, which holds only
    // while no installed scope asks about one: fail closed if one does.
    let unread_ok = s.read.is_none() && s.write.is_none_or(|w| w.labels.is_all() && w.types.is_all());
    let unread = || write_refused("this session may not WRITE an entity its scope asks about unread".into());
    match op {
        WriteOp::CreateNode { labels, props } => {
            let b = s.names_bits(labels);
            if let Some(r) = s.read {
                if !passes(&r.labels, b, READ_HIDES, READ_NAMES) {
                    return Err(unseen("node"));
                }
            }
            if let Some(w) = s.write {
                if !passes(&w.labels, b, WRITE_HIDES, WRITE_NAMES) {
                    return Err(node_unwritable(&w.labels, labels));
                }
                props_writable(w, props)?;
            }
        }
        WriteOp::CreateRel { rel_type, ends, props } => {
            let tb = s.bits(false, rel_type);
            if let Some(r) = s.read {
                let ends = match &ends {
                    Some([a, b]) => Some([m.node(s, names, a)?, m.node(s, names, b)?]),
                    None => None,
                };
                if !rel_seen(r, tb, ends) {
                    return Err(unseen("relationship"));
                }
            }
            if let Some(w) = s.write {
                if !passes(&w.types, tb, WRITE_HIDES, WRITE_NAMES) {
                    return Err(type_unwritable(rel_type));
                }
                props_writable(w, props)?;
            }
        }
        WriteOp::SetProp { target, key } => {
            match target {
                Target::Unread if !unread_ok => return Err(unread()),
                Target::Unread => {}
                Target::Node { labels } => {
                    let b = m.node(s, names, labels)?;
                    if let Some(r) = s.read {
                        if !passes(&r.labels, b, READ_HIDES, READ_NAMES) {
                            return Err(unseen("node"));
                        }
                    }
                    if let Some(w) = s.write {
                        if !passes(&w.labels, b, WRITE_HIDES, WRITE_NAMES) {
                            return Err(node_unwritable(&w.labels, &m.names(labels)));
                        }
                    }
                }
                Target::Rel { rel_type, ends } => {
                    let tb = m.token(s, names, false, *rel_type)?;
                    if let Some(r) = s.read {
                        let ends = match ends {
                            Some([a, b]) => Some([m.node(s, names, a)?, m.node(s, names, b)?]),
                            None => None,
                        };
                        if !rel_seen(r, tb, ends) {
                            return Err(unseen("relationship"));
                        }
                    }
                    if let Some(w) = s.write {
                        if !passes(&w.types, tb, WRITE_HIDES, WRITE_NAMES) {
                            return Err(type_unwritable(&m.type_named(*rel_type)));
                        }
                    }
                }
            }
            if let Some(w) = s.write {
                prop_writable(w, key)?;
            }
        }
        WriteOp::AddLabels { target, labels } | WriteOp::RemoveLabels { target, labels } => {
            let adding = matches!(op, WriteOp::AddLabels { .. });
            let now = match target {
                Target::Rel { .. } => {
                    return Err(write_refused(
                        "this session may not WRITE a label on a relationship: labels belong to nodes".into(),
                    ));
                }
                // Nothing to decide on the node: a write scope that names no
                // label, and a read scope that hides no row.
                Target::Unread if unread_ok => return Ok(()),
                Target::Unread => return Err(unread()),
                Target::Node { labels } => labels,
            };
            let nb = m.node(s, names, now)?;
            let named = s.names_bits(labels);
            // The node as the write leaves it: gaining a label can only add
            // to its verdict; losing one takes that label's part away.
            let after = if adding {
                nb | named
            } else {
                now.iter()
                    .filter_map(|t| m.labels.get(t))
                    .filter(|(n, _)| !labels.contains(n))
                    .fold(0, |b, (_, v)| b | v)
            };
            let after_names = || {
                let mut a = m.names(now);
                if adding {
                    let gained: Vec<String> = labels.iter().filter(|l| !a.contains(l)).cloned().collect();
                    a.extend(gained);
                } else {
                    a.retain(|l| !labels.contains(l));
                }
                a
            };
            if let Some(r) = s.read {
                if !passes(&r.labels, nb, READ_HIDES, READ_NAMES) {
                    return Err(unseen("node"));
                }
                if adding && !passes(&r.labels, after, READ_HIDES, READ_NAMES) {
                    return Err(write_refused(
                        "this session may not WRITE a label that would hide the node from it".into(),
                    ));
                }
            }
            if let Some(w) = s.write {
                if !passes(&w.labels, nb, WRITE_HIDES, WRITE_NAMES) {
                    return Err(node_unwritable(&w.labels, &m.names(now)));
                }
                if named & WRITE_HIDES != 0 {
                    let l = labels.iter().find(|l| w.labels.hidden.contains(*l)).cloned().unwrap_or_default();
                    return Err(write_refused(format!("this session may not WRITE nodes labelled `{l}`")));
                }
                if !passes(&w.labels, after, WRITE_HIDES, WRITE_NAMES) {
                    let named = labels.iter().map(|l| format!("`{l}`")).collect::<Vec<_>>().join(", ");
                    let verb = if adding { "adding" } else { "removing" };
                    return Err(write_refused(format!(
                        "this session may not WRITE the node {verb} {named} would leave: it could not write \
                         {} afterwards",
                        node_named(&after_names())
                    )));
                }
            }
        }
        WriteOp::Delete { target } => {
            // What keeps the target from being deleted by the write scope: a
            // label or type it denies, by name.
            let mut denied: Option<String> = None;
            match target {
                Target::Unread if !unread_ok => return Err(unread()),
                Target::Unread => {}
                Target::Node { labels } => {
                    let b = m.node(s, names, labels)?;
                    if let Some(r) = s.read {
                        if !passes(&r.labels, b, READ_HIDES, READ_NAMES) {
                            return Err(unseen("node"));
                        }
                    }
                    if b & WRITE_HIDES != 0 {
                        denied = Some(node_undeletable(s, m, labels));
                    }
                }
                Target::Rel { rel_type, ends } => {
                    let tb = m.token(s, names, false, *rel_type)?;
                    if let Some(r) = s.read {
                        let ends = match ends {
                            Some([a, b]) => Some([m.node(s, names, a)?, m.node(s, names, b)?]),
                            None => None,
                        };
                        if !rel_seen(r, tb, ends) {
                            return Err(unseen("relationship"));
                        }
                    }
                    if tb & WRITE_HIDES != 0 {
                        denied = Some(rel_undeletable(m, *rel_type));
                    }
                }
            }
            if let Some(w) = s.write {
                if !w.may_delete {
                    return Err(no_delete());
                }
                if let Some(why) = denied {
                    return Err(write_refused(why));
                }
            }
        }
    }
    Ok(())
}

/// Why a node with label tokens `labels`, one of which the write scope
/// denies, may not be deleted.
fn node_undeletable(s: Scopes<'_>, m: &Memo, labels: &[u32]) -> String {
    let hidden = s.write.map(|w| &w.labels.hidden);
    let l = m.names(labels).into_iter().find(|l| hidden.is_some_and(|h| h.contains(l)));
    format!("this session may not WRITE nodes labelled `{}`, and deleting one writes it", l.unwrap_or_default())
}

/// Why a relationship of type token `rel_type`, which the write scope
/// denies, may not be deleted.
fn rel_undeletable(m: &Memo, rel_type: u32) -> String {
    format!("this session may not WRITE relationships of type `{}`, and deleting one writes it", m.type_named(rel_type))
}

/// A delete under a write scope that holds no DELETE.
fn no_delete() -> crate::GraphError {
    write_refused("this session may not delete from this graph: it holds no DELETE on it".into())
}

// ─── A transaction's writes, decided again at its COMMIT ────────────────────

/// What one of a transaction's buffered writes changes, as its `COMMIT`
/// would publish it (remediation plan M1): read from the transaction's
/// buffer and from the store at its snapshot when the `COMMIT` decides it
/// ([`crate::Graph::recheck_writes`]), never noted while the write is made,
/// so a write costs nothing for a `COMMIT` that may never ask (budget RP1).
///
/// It is the net effect: a label a transaction added and removed again, or a
/// property it set back to what it was, is no change, since it is not one
/// the `COMMIT` publishes. Labels, types and properties are the store's
/// tokens, named only when a scope asks about them.
pub(crate) enum Change<'a> {
    /// A node the transaction created.
    NodeCreated {
        /// Its labels.
        labels: &'a [u32],
        /// The properties it holds.
        props: &'a [u32],
    },
    /// A node the transaction wrote.
    NodeWritten {
        /// Its labels at the transaction's snapshot.
        before: &'a [u32],
        /// Its labels as the transaction leaves them.
        after: &'a [u32],
        /// The properties whose values it changed, removed or created.
        props: &'a [u32],
    },
    /// A node the transaction deleted.
    NodeDeleted {
        /// Its labels at the transaction's snapshot.
        labels: &'a [u32],
    },
    /// A relationship the transaction created.
    RelCreated {
        /// Its type.
        rel_type: u32,
        /// The properties it holds.
        props: &'a [u32],
    },
    /// A relationship the transaction wrote.
    RelWritten {
        /// Its type.
        rel_type: u32,
        /// The properties whose values it changed, removed or created.
        props: &'a [u32],
    },
    /// A relationship the transaction deleted.
    RelDeleted {
        /// Its type.
        rel_type: u32,
    },
}

/// A write scope deciding again, change by change, what a transaction's
/// buffered writes change ([`Change`]): each is admitted exactly when the
/// write choke point would admit the writes that made it under that scope
/// ([`authorize_write`]), and refused with the choke point's refusal, naming
/// the label, type or property. A scope narrowed on anything the transaction
/// did not change takes nothing from it.
///
/// Each token is named once, and only when the scope asks about it: a scope
/// that names no label or type reads no label's or type's name, and one that
/// denies no property reads no property's.
pub(crate) struct Recheck<'a> {
    /// The scope in force at the `COMMIT`.
    w: &'a WriteScope,
    /// Where the tokens are named.
    names: &'a dyn TokenNames,
    /// The verdict on each label and type token met, and its name.
    memo: Memo,
    /// The name of each property token met.
    props: BTreeMap<u32, String>,
}

impl<'a> Recheck<'a> {
    /// Decide again under `w`, naming tokens through `names`.
    pub(crate) fn new(w: &'a WriteScope, names: &'a dyn TokenNames) -> Recheck<'a> {
        Recheck {
            w,
            names,
            memo: Memo { install: 0, dictionary: names.dictionary(), labels: BTreeMap::new(), types: BTreeMap::new() },
            props: BTreeMap::new(),
        }
    }

    /// Whether the scope admits `change`: `Ok`, or the refusal.
    pub(crate) fn decide(&mut self, change: Change<'_>) -> Result<(), crate::GraphError> {
        let w = self.w;
        let s = Scopes { read: None, write: Some(w) };
        let labels_asked = !w.labels.is_all();
        let types_asked = !w.types.is_all();
        match change {
            Change::NodeCreated { labels, props } => {
                if labels_asked {
                    let b = self.memo.node(s, self.names, labels)?;
                    if !passes(&w.labels, b, WRITE_HIDES, WRITE_NAMES) {
                        return Err(node_unwritable(&w.labels, &self.memo.names(labels)));
                    }
                }
                self.props_writable(props)
            }
            Change::NodeWritten { before, after, props } => {
                if labels_asked {
                    self.relabel_writable(s, before, after)?;
                }
                self.props_writable(props)
            }
            Change::NodeDeleted { labels } => {
                if !w.may_delete {
                    return Err(no_delete());
                }
                if labels_asked && self.memo.node(s, self.names, labels)? & WRITE_HIDES != 0 {
                    return Err(write_refused(node_undeletable(s, &self.memo, labels)));
                }
                Ok(())
            }
            Change::RelCreated { rel_type, props } | Change::RelWritten { rel_type, props } => {
                if types_asked {
                    let tb = self.memo.token(s, self.names, false, rel_type)?;
                    if !passes(&w.types, tb, WRITE_HIDES, WRITE_NAMES) {
                        return Err(type_unwritable(&self.memo.type_named(rel_type)));
                    }
                }
                self.props_writable(props)
            }
            Change::RelDeleted { rel_type } => {
                if !w.may_delete {
                    return Err(no_delete());
                }
                if types_asked && self.memo.token(s, self.names, false, rel_type)? & WRITE_HIDES != 0 {
                    return Err(write_refused(rel_undeletable(&self.memo, rel_type)));
                }
                Ok(())
            }
        }
    }

    /// A node written from labels `before` to labels `after`: the node as it
    /// was must be one the scope writes, as for any write to it; and when its
    /// labels changed, no label it gained or lost may be one the scope
    /// denies, and the node as it is left must be one the scope writes — the
    /// choke point's rule for a label added or removed.
    fn relabel_writable(&mut self, s: Scopes<'_>, before: &[u32], after: &[u32]) -> Result<(), crate::GraphError> {
        let w = self.w;
        let nb = self.memo.node(s, self.names, before)?;
        if !passes(&w.labels, nb, WRITE_HIDES, WRITE_NAMES) {
            return Err(node_unwritable(&w.labels, &self.memo.names(before)));
        }
        let gained: Vec<u32> = after.iter().filter(|t| !before.contains(t)).copied().collect();
        let lost: Vec<u32> = before.iter().filter(|t| !after.contains(t)).copied().collect();
        if gained.is_empty() && lost.is_empty() {
            return Ok(());
        }
        for t in gained.iter().chain(&lost) {
            if self.memo.token(s, self.names, true, *t)? & WRITE_HIDES != 0 {
                let l = self.memo.names(std::slice::from_ref(t)).pop().unwrap_or_default();
                return Err(write_refused(format!("this session may not WRITE nodes labelled `{l}`")));
            }
        }
        let ab = self.memo.node(s, self.names, after)?;
        if !passes(&w.labels, ab, WRITE_HIDES, WRITE_NAMES) {
            let listed =
                |ts: &[u32]| self.memo.names(ts).iter().map(|l| format!("`{l}`")).collect::<Vec<_>>().join(", ");
            let what = match (gained.is_empty(), lost.is_empty()) {
                (false, true) => format!("adding {}", listed(&gained)),
                (true, false) => format!("removing {}", listed(&lost)),
                _ => format!("adding {} and removing {}", listed(&gained), listed(&lost)),
            };
            return Err(write_refused(format!(
                "this session may not WRITE the node {what} would leave: it could not write {} afterwards",
                node_named(&self.memo.names(after))
            )));
        }
        Ok(())
    }

    /// Every property token in `props`, as the scope lets a write set,
    /// remove or create it.
    fn props_writable(&mut self, props: &[u32]) -> Result<(), crate::GraphError> {
        if self.w.denied_props.is_empty() {
            return Ok(());
        }
        for t in props {
            if !self.props.contains_key(t) {
                let name = self.names.prop_name(*t)?;
                self.props.insert(*t, name);
            }
            if let Some(name) = self.props.get(t) {
                prop_writable(self.w, name)?;
            }
        }
        Ok(())
    }
}

/// Whether the running statement may see a node whose FULL label set is
/// `labels` — the store's, never the labels a value claims. Every node, with
/// no scope installed.
///
/// For a node reached by id rather than by a pattern, which the rewrite never
/// sees: `startNode` and `endNode` fetch the id a relationship value carries,
/// and a value a caller built through the engine API can name any id.
pub(crate) fn sees_node(labels: &[String]) -> bool {
    SCOPE.with(|c| c.borrow().as_ref().is_none_or(|s| s.labels.sees(labels)))
}

/// Whether the running statement may see a schema entry — an index or a
/// constraint — over the labels `names` (relationship types, when
/// `on_relationships`) and the properties `props` (remediation plan M8):
/// each of them a label or type an entity may carry and be seen, and none a
/// property it may not read. Every entry, with no scope installed.
///
/// `SHOW INDEXES` named every entry, so a session that may see no `Secret`
/// node, and may not read `salary`, read both names there. A label that an
/// entity carrying it alone could not be seen with is one the session cannot
/// see, so an index over several labels is listed only if it may see each.
pub(crate) fn sees_schema(on_relationships: bool, names: &[String], props: &[String]) -> bool {
    SCOPE.with(|c| {
        c.borrow().as_ref().is_none_or(|s| {
            let v = if on_relationships { &s.types } else { &s.labels };
            names.iter().all(|n| v.sees(std::slice::from_ref(n))) && !props.iter().any(|p| s.denied_props.contains(p))
        })
    })
}

/// Whether the running statement may see the index `def`: [`sees_schema`]
/// over what it is declared on and every property it holds, a vector or
/// sparse index's filter columns included. `SHOW INDEXES` lists by it, and
/// every statement that names an index answers one it hides as one that does
/// not exist, so a guessed name tells the session nothing the listing does
/// not.
pub(crate) fn sees_index(def: &crate::IndexDef) -> bool {
    if SCOPE.with(|c| c.borrow().is_none()) {
        return true;
    }
    let (on_relationships, names, props): (bool, &[String], Vec<String>) = match def {
        crate::IndexDef::Vector { labels, prop, config } => (
            config.on_relationships,
            labels,
            std::iter::once(prop).chain(&config.filter_props).cloned().collect(),
        ),
        crate::IndexDef::Sparse { label, prop, config } => (
            false,
            std::slice::from_ref(label),
            std::iter::once(prop).chain(&config.filter_props).cloned().collect(),
        ),
        crate::IndexDef::Trigram { label, prop } | crate::IndexDef::Point { label, prop } => {
            (false, std::slice::from_ref(label), vec![prop.clone()])
        }
        crate::IndexDef::Fulltext { labels, props, on_relationships, .. } => (*on_relationships, labels, props.clone()),
        crate::IndexDef::Range { label, props, on_relationships } => {
            (*on_relationships, std::slice::from_ref(label), props.clone())
        }
    };
    sees_schema(on_relationships, names, &props)
}

/// Whether the running statement may see the constraint `def`, as
/// [`sees_index`] decides for an index: `SHOW CONSTRAINTS` lists by it, and
/// `DROP CONSTRAINT` answers one it hides as one that does not exist.
pub(crate) fn sees_constraint(def: &crate::ConstraintDef) -> bool {
    sees_schema(def.on_relationships, std::slice::from_ref(&def.label), &def.props)
}

/// Hold a schema declaration to the running statement's scope (security
/// milestone §4.5, a denied property in an index position): an index of any
/// kind, or a constraint, over a property the statement may not read — a
/// vector or sparse index's `WITH` filter columns among them — or over a
/// label or relationship type it cannot see, is refused by name. Before
/// anything is read, so the refusal is the same whatever the graph holds.
///
/// A declaration reads its population: a constraint's build reads every
/// value, as the store holds it, and refuses a duplicate or a missing one by
/// saying so, and an index is built from every value. Declared by a session
/// that may not read `email`, "existing duplicate `email` blocks …" told it
/// that two people share one, and the index it declared was built from every
/// value of a property it may not read. A constraint is refused to a
/// statement whose scope hides rows, over any label or type (L-1109): its
/// build reads the nodes another label hides, and the relationships a hidden
/// endpoint or type hides, and a session hiding `Secret` that declared one
/// over `Person` learnt from "existing duplicate" that a secret person shared
/// a visible one's email.
pub(crate) fn hold_schema(cmd: &engram_cypher::stmt::SchemaCmd) -> Result<(), crate::GraphError> {
    use engram_cypher::stmt::SchemaCmd as S;
    let Some(scope) = current() else {
        return Ok(());
    };
    let (on_relationships, names, props): (bool, &[String], Vec<&String>) = match cmd {
        S::CreateVectorIndex { labels, prop, with, on_relationships, .. } => {
            (*on_relationships, labels, std::iter::once(prop).chain(with).collect())
        }
        S::CreateSparseIndex { label, prop, with, .. } => {
            (false, std::slice::from_ref(label), std::iter::once(prop).chain(with).collect())
        }
        S::CreateTrigramIndex { label, prop, .. } | S::CreatePointIndex { label, prop, .. } => {
            (false, std::slice::from_ref(label), vec![prop])
        }
        S::CreateFulltextIndex { labels, props, on_relationships, .. } => {
            (*on_relationships, labels, props.iter().collect())
        }
        S::CreateRangeIndex { label, props, on_relationships, .. }
        | S::CreateConstraint { label, props, on_relationships, .. } => {
            (*on_relationships, std::slice::from_ref(label), props.iter().collect())
        }
        // An index Engram does not build reads nothing: it is refused by
        // name when it runs.
        S::Show { .. }
        | S::Transactions(_)
        | S::DropIndex { .. }
        | S::DropConstraint { .. }
        | S::CreateUnsupportedIndex { .. } => {
            return Ok(());
        }
    };
    let seen = if on_relationships { &scope.types } else { &scope.labels };
    if let Some(n) = names.iter().find(|n| !seen.sees(std::slice::from_ref(*n))) {
        sometimes!("access.a shape a restricted session cannot hold was refused", true);
        let (what, whose) = if on_relationships { ("relationship type", "relationships") } else { ("label", "nodes") };
        return Err(crate::GraphError::Forbidden(format!(
            "`{n}` is a {what} this session cannot see, and an index or constraint over it would read its {whose}"
        )));
    }
    if let Some(p) = props.into_iter().find(|p| scope.denied_props.contains(*p)) {
        sometimes!("access.a use of a denied property was refused", true);
        return Err(crate::GraphError::Forbidden(format!(
            "`{p}` is not readable by this session, and an index or constraint over it would read it"
        )));
    }
    // A constraint over what the session sees still reads what it does not:
    // its build reads every node of its label, or relationship of its type,
    // as the store holds them, those another label or an endpoint hides
    // among them, and answers "existing duplicate", "an existing node
    // lacks", or the constraint declared. Each says something about the
    // rows it cannot see. An index's build answers nothing about them.
    if matches!(cmd, S::CreateConstraint { .. }) && scope.rows_restricted() {
        sometimes!("access.a shape a restricted session cannot hold was refused", true);
        return Err(crate::GraphError::Forbidden(
            "`CREATE CONSTRAINT` is refused to a session that sees only some labels or relationship types: \
             building a constraint reads every node or relationship it covers, those the session cannot see \
             among them, and its answer would say something about them"
                .into(),
        ));
    }
    Ok(())
}

/// Whether the running statement's scope hides rows — a label, type or row
/// restriction — as `hold_params` asks.
pub(crate) fn rows_restricted_now() -> bool {
    SCOPE.with(|c| c.borrow().as_ref().is_some_and(|s| s.rows_restricted()))
}

/// Whether the running statement may not read, or may not write, some part of
/// its graph: a read scope or a write scope is installed, which only one that
/// restricts something is.
pub(crate) fn reach_limited_now() -> bool {
    SCOPE.with(|c| c.borrow().is_some()) || WRITE.with(|c| c.borrow().is_some())
}

/// Hold a caller's parameters to the running statement's scope: under one
/// that restricts rows, none may hold a node, relationship, path or peer, at
/// any depth.
///
/// The rewrite holds what a pattern BINDS to the scope. A value the caller
/// built was bound by nothing: it names whatever id the caller chose and
/// claims whatever labels or type it likes, and the visibility condition
/// reads a value's labels (`x:Secret`), not the store's. A traversal starts
/// from its id and a write lands on it, so `WITH $n AS x REMOVE x:Secret`
/// took the hidden label off a hidden node and `WITH $n AS x MATCH (x)-->(y)`
/// walked out of one. `startNode`/`endNode` fetch through a hook that holds
/// the node to the scope ([`sees_node`]); nothing holds a traversal or a
/// write to it. So the parameter is refused by name before anything runs, as
/// Bolt refuses one on the wire, and Neo4j refuses them too. A scope that
/// hides no entity takes them as before: it can reach none it may not see.
pub(crate) fn hold_params(params: &BTreeMap<String, Value>) -> Result<(), RunError> {
    let restricted = SCOPE.with(|c| c.borrow().as_ref().is_some_and(|s| s.rows_restricted()));
    if !restricted {
        return Ok(());
    }
    // One of the engine's own, whose name no statement can write, holds what it
    // was worked out from: the parameter that gave it is the one named.
    let (own, given): (Vec<_>, Vec<_>) = params.iter().partition(|(name, _)| name.starts_with(char::is_control));
    for (name, v) in given.into_iter().chain(own) {
        if let Some(kind) = entity_in(v) {
            counted!("access.entity parameters refused");
            sometimes!("access.a shape a restricted session cannot hold was refused", true);
            return Err(refuse(format!(
                "an entity passed as a parameter (`${name}` holds a {kind}) is refused to a session \
                 that sees only some labels or relationship types: its id and labels are the \
                 caller's, not the graph's; pass its elementId() and match it instead"
            )));
        }
    }
    Ok(())
}

/// What kind of entity `v` holds, at any depth, if any.
pub(crate) fn entity_in(v: &Value) -> Option<&'static str> {
    match v {
        Value::Node { .. } => Some("node"),
        Value::Rel { .. } => Some("relationship"),
        Value::Path(_) => Some("path"),
        Value::Peer { .. } => Some("node or relationship that is not of this namespace"),
        Value::List(xs) => xs.iter().find_map(entity_in),
        Value::Map(m) => m.values().find_map(entity_in),
        _ => None,
    }
}

// ─── Procedures, by what they declare they read ─────────────────────────────

/// A procedure call refused for a property the statement may not read.
fn call_refused(what: String) -> RunError {
    sometimes!("access.a use of a denied property was refused", true);
    refuse(what)
}

/// Hold a procedure call to the running statement's scopes by its catalogue
/// entry (remediation plan M10): one that does not declare what it reads of
/// the graph's properties is refused to a statement held to any scope, read
/// or write. What it reads could not be checked, so it fails closed; the
/// catalogue test keeps every entry declared.
pub(crate) fn hold_procedure(sig: &engram_proc::ProcedureSignature) -> Result<(), RunError> {
    // A call that may read any property — a change feed of every property —
    // is refused here, where every call arrives, to a session that may not
    // read them all. Its arguments name nothing a hold could follow.
    if sig.properties == engram_proc::PropertyReads::WholeGraph {
        // Any READ scope, not only one that denies a property: a
        // row-restricted session must not see a change, or a past row, of a
        // label it cannot. A write scope bounds what it may write, and a call
        // that only reads writes nothing; one that writes is held to it too.
        let writes = !matches!(sig.mode, engram_proc::ProcMode::Read);
        if SCOPE.with(|c| c.borrow().is_some()) || (writes && WRITE.with(|c| c.borrow().is_some())) {
            sometimes!("access.a call that may read any property was refused to a scoped session", true);
            return Err(refuse(format!(
                "`{}` may read any property of the graph, and this session may not read every one",
                sig.display
            )));
        }
        return Ok(());
    }
    // A statement text the call runs (`engram.snapshot.run`) is held as the
    // statement it is, when it runs: under this scope the enforcer rewrites
    // it and the column check reads it, like any statement. Not refused here.
    if sig.properties != engram_proc::PropertyReads::Undeclared {
        return Ok(());
    }
    if SCOPE.with(|c| c.borrow().is_none()) && WRITE.with(|c| c.borrow().is_none()) {
        return Ok(());
    }
    sometimes!("access.a shape a restricted session cannot hold was refused", true);
    Err(refuse(format!(
        "`{}` does not declare the properties it reads, and is refused to a session held to a scope",
        sig.display
    )))
}

/// Hold one procedure call's evaluated arguments to the running statement's
/// scope, as its catalogue entry `sig` declares what they name (remediation
/// plan M10): a property its configuration names must be one the statement
/// may read, and an index it names one the statement may see — which an index
/// covering a property it may not read is not. The value held is the value
/// the call is given — never a second evaluation, which a `rand()` could
/// answer differently. Nothing to hold under no scope.
///
/// The statement's own expressions were held before it ran: `r.fee` anywhere
/// but the final `RETURN` is refused. A procedure reads what its call names
/// instead — an algorithm weights its projection by the property its
/// configuration names, a full-text or vector query reads what its index
/// covers — so without this, a session that may not read `fee` ranked every
/// node by it.
///
/// An encrypted property the session holds no `DECRYPT` on is held the same
/// way, scope or none (remediation plan H13): an algorithm weighted by it
/// would read its values, and without `DECRYPT` would silently run as if
/// every weight were 1.0. One it holds `DECRYPT` on is refused too, as an
/// order over it (remediation plan M24; the security review's F198): the
/// call orders and compares what it computes from the values. The
/// statement's column check refused every configuration it could read before
/// the statement ran; this holds one the statement computed as it ran.
///
/// For an entry that reads an index, the index's definition is returned as it
/// was held — `None` if the argument names none — and the caller answers the
/// query over that one, never a second read of it: a `DROP INDEX` and a
/// `CREATE INDEX` of the same name committed between the two reads would have
/// the query answered over a definition nothing held. An index the scope hides
/// ([`sees_index`]) — one covering a property the statement may not read,
/// among them — is held as no index at all: `None`, so the call refuses it as
/// a name nothing holds, whatever kind it is.
pub(crate) fn hold_call(
    graph: &Graph,
    sig: &engram_proc::ProcedureSignature,
    args: &[&Value],
) -> Result<Option<crate::IndexDef>, RunError> {
    let scope = current().filter(|s| !s.denied_props.is_empty());
    match sig.properties {
        engram_proc::PropertyReads::ConfigKeys(keys) => {
            let withheld = graph.withheld_names();
            if scope.is_none() && withheld.is_empty() && !graph.encrypts_any() {
                return Ok(None);
            }
            for arg in args {
                let Value::Map(config) = arg else {
                    continue;
                };
                for key in keys {
                    let Some(value) = config.get(*key) else {
                        continue;
                    };
                    let named = crate::config_names::Named::of(value);
                    // It may name any property, and there is one here the call
                    // may not read. A key the call only writes under is held
                    // for what a session may not write or open.
                    if named.unread
                        && (scope.is_some() || !withheld.is_empty() || crate::columns::config_key_reads(key))
                    {
                        return Err(call_refused(format!(
                            "the `{key}` in the configuration of `{}` is not a property's name, nor a list or a map of \
                             names, so which properties it names cannot be checked, and the call is refused",
                            sig.display
                        )));
                    }
                    for p in &named.names {
                        if let Some(shredded) = withheld.get(p) {
                            counted!("access.procedure calls refused for an encrypted property they would read");
                            // Of one encrypted since the statement began the reason
                            // is the one every session has.
                            if !*shredded && graph.encrypted_since_the_statement_began(p) {
                                if let Some(refused) = crate::columns::config_read_refused(graph, sig.display, key, p) {
                                    return Err(refused);
                                }
                            }
                            return Err(crate::columns::config_read_withheld(sig.display, key, p, *shredded));
                        }
                        if let Some(refused) = crate::columns::config_read_refused(graph, sig.display, key, p) {
                            counted!("access.procedure calls refused for an encrypted property they would read");
                            return Err(refused);
                        }
                        if scope.as_ref().is_some_and(|s| s.denied_props.contains(p)) {
                            return Err(call_refused(format!(
                                "`{p}` is not readable by this session, and `{}` would read it: its configuration \
                                 names it as `{key}`",
                                sig.display
                            )));
                        }
                    }
                }
            }
        }
        engram_proc::PropertyReads::IndexArg(i) => {
            // A name that is not a string, or no such index, is the
            // procedure's own refusal to make — from the `None` returned,
            // not from a read of its own.
            let Some(Value::Str(index)) = args.get(i) else {
                return Ok(None);
            };
            let def = graph.index_def(index)?;
            // One the scope hides is not there for this statement, as it is
            // not in its `SHOW INDEXES` (M8): refused as a name nothing
            // holds, by the procedure, with its code and words. Refused as
            // forbidden, or as the wrong kind, it told a session that guessed
            // the name that the index exists.
            if def.as_ref().is_some_and(|d| !sees_index(d)) {
                return Ok(None);
            }
            // No index is ever declared over an encrypted property
            // (`columns::check_schema`), its filter columns included — but an
            // ENCRYPT racing the CREATE can leave one, so a withheld property
            // it covers is refused by name, scope or none, as the other arms
            // refuse one (the rev 275 review).
            if let Some(def) = &def {
                let covers: Vec<&String> = match def {
                    crate::IndexDef::Vector { prop, config, .. } => {
                        std::iter::once(prop).chain(config.filter_props.iter()).collect()
                    }
                    crate::IndexDef::Sparse { prop, config, .. } => {
                        std::iter::once(prop).chain(config.filter_props.iter()).collect()
                    }
                    crate::IndexDef::Trigram { prop, .. } | crate::IndexDef::Point { prop, .. } => vec![prop],
                    crate::IndexDef::Fulltext { props, .. } | crate::IndexDef::Range { props, .. } => {
                        props.iter().collect()
                    }
                };
                let withheld = graph.withheld_names();
                if let Some(p) = covers.iter().find(|p| withheld.contains_key(**p)) {
                    counted!("access.procedure calls refused for an encrypted property they would read");
                    let why = if withheld[*p] {
                        "its column key was destroyed, so its values open for no one"
                    } else {
                        "this session holds no DECRYPT on it"
                    };
                    return Err(RunError::Forbidden(format!(
                        "`{}` over the index `{index}` would read the encrypted property `{p}`, and is refused: {why}",
                        sig.display
                    )));
                }
            }
            return Ok(def);
        }
        engram_proc::PropertyReads::PropertyArg(i) => {
            if let Some(Value::Str(p)) = args.get(i) {
                // A sketch of an encrypted property's values is a read of
                // them, as a weight is (H13): held scope or none.
                if let Some(shredded) = graph.withheld_names().get(p) {
                    counted!("access.procedure calls refused for an encrypted property they would read");
                    let why = if *shredded {
                        "its column key was destroyed, so its values open for no one"
                    } else {
                        "this session holds no DECRYPT on it"
                    };
                    return Err(RunError::Forbidden(format!(
                        "`{}` would read the encrypted property `{p}`, and is refused: {why}",
                        sig.display
                    )));
                }
                if scope.as_ref().is_some_and(|s| s.denied_props.contains(p)) {
                    return Err(call_refused(format!(
                        "`{p}` is not readable by this session, and `{}` would read it",
                        sig.display
                    )));
                }
            }
        }
        // What it reads cannot be named ahead of the call: refused to any
        // session that may not read every property ([`hold_procedure`]
        // refuses it under any scope at all, before this).
        engram_proc::PropertyReads::WholeGraph if scope.is_some() => {
            sometimes!("access.a call that may read any property was refused to a scoped session", true);
            return Err(call_refused(format!(
                "`{}` may read any property of the graph, and this session may not read every one",
                sig.display
            )));
        }
        // Held where the result is fetched ([`hold_result`]), where the
        // names are filtered ([`readable_names`]), as each named index is
        // resolved ([`hold_index`]), or nothing to hold.
        // Held as a statement when it runs (see `hold_procedure`).
        // Held by the call itself, entity by entity, as it reads them
        // (`Graph::export_scope`).
        engram_proc::PropertyReads::InnerStatement(_)
        | engram_proc::PropertyReads::AsReturned
        | engram_proc::PropertyReads::WholeGraph
        | engram_proc::PropertyReads::CachedResult
        | engram_proc::PropertyReads::PropertyNames
        | engram_proc::PropertyReads::NamedIndexes
        | engram_proc::PropertyReads::NoProperty
        | engram_proc::PropertyReads::AsItsClause
        | engram_proc::PropertyReads::Undeclared => {}
    }
    Ok(None)
}

/// Hold one index a call names inside its specification — a hybrid search's
/// sources ([`engram_proc::PropertyReads::NamedIndexes`]) — as a search of
/// that index alone would be held: one the running statement may not see —
/// whose properties it may not all read, among them — is held as no index.
pub(crate) fn hold_index(
    graph: &Graph,
    sig: &engram_proc::ProcedureSignature,
    index: &str,
) -> Result<Option<crate::IndexDef>, RunError> {
    let as_search = engram_proc::ProcedureSignature { properties: engram_proc::PropertyReads::IndexArg(0), ..*sig };
    hold_call(graph, &as_search, &[&Value::Str(index.to_string())])
}

/// Hold the cached algorithm result under `key` to the running statement's
/// scope by what it was computed from (remediation plan M10): it is served
/// only to a statement that could have read all of it. A result is cached for
/// the graph, and another session may have computed it from a property this
/// one may not read — by name, or through rows its statement read.
///
/// So is an encrypted property the running session holds no `DECRYPT` on
/// (remediation plan H13): a result computed from its values — as a weight,
/// or through rows a statement holding `DECRYPT` read — is served only to a
/// session that could open them too.
pub(crate) fn hold_result(graph: &Graph, key: &str, from: &crate::algo::ComputedFrom) -> Result<(), RunError> {
    match withheld_result(graph, key, from) {
        None => Ok(()),
        Some((true, why)) => {
            counted!("access.procedure calls refused for an encrypted property they would read");
            Err(RunError::Forbidden(why))
        }
        Some((false, why)) => Err(call_refused(why)),
    }
}

/// Whether the cached algorithm result computed `from` is one the running
/// statement would be served: [`hold_result`]'s decision, asked without
/// refusing anything. `engram.algo.result.list` lists by it: a listing names
/// each result's key, algorithm and size, so it names only the results
/// `engram.algo.result.stream` would serve the session.
pub(crate) fn serves_result(graph: &Graph, from: &crate::algo::ComputedFrom) -> bool {
    withheld_result(graph, "", from).is_none()
}

/// Why the cached result under `key`, computed `from`, is withheld from the
/// running statement, if it is: whether for an encrypted property, and the
/// refusal that says so.
fn withheld_result(graph: &Graph, key: &str, from: &crate::algo::ComputedFrom) -> Option<(bool, String)> {
    let withheld = graph.withheld_names();
    let decrypted = match from {
        crate::algo::ComputedFrom::Properties(ps) => ps.iter().find(|p| withheld.contains_key(*p)).cloned(),
        crate::algo::ComputedFrom::RowsReadingAllBut(unread) => withheld.keys().find(|p| !unread.contains(*p)).cloned(),
    };
    if let Some(p) = decrypted {
        return Some((
            true,
            format!(
                "the cached result `{key}` was computed from the encrypted property `{p}`, which this session holds no \
                 DECRYPT on"
            ),
        ));
    }
    let scope = current().filter(|s| !s.denied_props.is_empty())?;
    match from {
        crate::algo::ComputedFrom::Properties(ps) if ps.iter().any(|p| scope.denied_props.contains(p)) => Some((
            false,
            format!("the cached result `{key}` was computed from a property that is not readable by this session"),
        )),
        crate::algo::ComputedFrom::RowsReadingAllBut(unread) if !scope.denied_props.is_subset(unread) => Some((
            false,
            format!(
                "the cached result `{key}` was computed from rows read by a statement that could read \
                 properties not readable by this session"
            ),
        )),
        _ => None,
    }
}

/// `names` — the graph's property names, as a procedure lists them — without
/// the ones the running statement may not read (remediation plan M10).
pub(crate) fn readable_names(mut names: Vec<String>) -> Vec<String> {
    if let Some(s) = current() {
        names.retain(|n| !s.denied_props.contains(n));
    }
    names
}

/// `props` without the properties the running statement may not read.
pub(crate) fn strip(mut props: BTreeMap<String, Value>) -> BTreeMap<String, Value> {
    if !STRIPS.with(Cell::get) || props.is_empty() {
        return props;
    }
    SCOPE.with(|c| {
        if let Some(s) = c.borrow().as_ref() {
            let before = props.len();
            props.retain(|k, _| !s.denied_props.contains(k));
            if props.len() < before {
                counted!("access.denied properties dropped from a value");
            }
        }
    });
    props
}

/// The morsel executor, handing each worker the statement's scopes — a
/// worker that builds a value strips it like the coordinator does, and one
/// that writes is held to the write scope like the coordinator is.
pub(crate) struct CarryAccess {
    pub(crate) inner: Arc<dyn crate::ScopedExec>,
    pub(crate) scope: Option<Arc<AccessScope>>,
    pub(crate) write: Option<Arc<WriteScope>>,
}

impl crate::ScopedExec for CarryAccess {
    fn width(&self) -> usize {
        self.inner.width()
    }

    fn for_each(&self, n: usize, f: &(dyn Fn(usize) + Sync)) {
        let (scope, write) = (&self.scope, &self.write);
        self.inner
            .for_each(n, &|i| with_access(scope.clone(), || with_write_scope(write.clone(), || f(i))));
    }
}

// ─── The rewrite, before the statement runs ─────────────────────────────────

/// Hold `query` to the running statement's scope: every pattern given the
/// visibility condition, every denied property read absent in the final
/// `RETURN` and refused elsewhere. `None` — no scope, run it as written.
pub(crate) fn enforce(graph: &Graph, query: &Query) -> Result<Option<Query>, RunError> {
    let Some(scope) = current() else {
        return Ok(None);
    };
    let mut q = query.clone();
    let mut e = Enforcer {
        graph,
        scope: &scope,
        fresh: 0,
    };
    e.query(&mut q, true)?;
    counted!("access.statements held to a scope");
    Ok(Some(q))
}

/// [`enforce`] for one arm read from another namespace, under that
/// namespace's scope.
pub(crate) fn enforce_single(graph: &Graph, arm: SingleQuery) -> Result<SingleQuery, RunError> {
    let Some(scope) = current() else {
        return Ok(arm);
    };
    let mut q = Query::Single(arm);
    let mut e = Enforcer {
        graph,
        scope: &scope,
        fresh: 0,
    };
    e.query(&mut q, true)?;
    match q {
        Query::Single(s) => Ok(s),
        Query::Union { .. } => unreachable!("an arm stays an arm"),
    }
}

/// Where an expression sits: the statement's final `RETURN`, where a denied
/// property reads absent, or anywhere else, where it is refused.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Ctx {
    Final,
    Value,
}

struct Enforcer<'a> {
    graph: &'a Graph,
    scope: &'a AccessScope,
    fresh: usize,
}

fn refuse(what: String) -> RunError {
    RunError::Forbidden(what)
}

fn call(name: &str, args: Vec<Expr>) -> Expr {
    Expr::Call {
        name: name.into(),
        distinct: false,
        args,
        star: false,
    }
}

/// `parts` joined by OR, in order, as the parser joins a chain
/// (`Expr::join`): a scope may name any number of labels, and a tree with a
/// level for each is one the evaluator recurses that deep into.
fn any_of(parts: Vec<Expr>) -> Option<Expr> {
    Expr::join(parts, Expr::Or)
}

/// `parts` joined by AND, likewise: a path has a condition or two per hop.
fn all_of(parts: Vec<Expr>) -> Option<Expr> {
    Expr::join(parts, Expr::And)
}

fn and(a: Option<Expr>, b: Expr) -> Expr {
    match a {
        Some(a) => Expr::And(Box::new(a), Box::new(b)),
        None => b,
    }
}

impl Enforcer<'_> {
    fn fresh(&mut self, what: &str) -> String {
        self.fresh += 1;
        format!("\u{0}{what}{}", self.fresh)
    }

    fn denied(&self, key: &str) -> bool {
        self.scope.denied_props.contains(key)
    }

    fn prop_refused(&self, key: &str, position: &str) -> RunError {
        sometimes!("access.a use of a denied property was refused", true);
        refuse(format!(
            "`{key}` is not readable by this session, and {position} would read it — it reads as \
             absent only in the statement's final RETURN"
        ))
    }

    fn row_refused(&self, what: &str) -> RunError {
        sometimes!("access.a shape a restricted session cannot hold was refused", true);
        refuse(format!(
            "{what} is refused to a session that sees only some labels or relationship types"
        ))
    }

    /// `x` may be seen: its labels, as the scope allows. `known` are labels
    /// the pattern already requires it to carry, which can settle part of
    /// the question before a row exists.
    fn node_visible(&self, x: &str, known: &[String]) -> Option<Expr> {
        let v = &self.scope.labels;
        if known.iter().any(|l| v.hidden.contains(l)) {
            return Some(Expr::Bool(false));
        }
        let has = |l: &String| Expr::HasLabels {
            of: Box::new(Expr::Var(x.into())),
            labels: vec![l.clone()],
        };
        let mut parts = Vec::new();
        if let Some(only) = &v.only {
            if !known.iter().any(|l| only.contains(l)) {
                // A node with none of the labels: `false`, not an empty OR.
                parts.push(any_of(only.iter().map(has).collect()).unwrap_or(Expr::Bool(false)));
            }
        }
        if let Some(h) = any_of(v.hidden.iter().map(has).collect()) {
            parts.push(Expr::Not(Box::new(h)));
        }
        all_of(parts)
    }

    /// `r` may be seen: its type, as the scope allows. `known` are the types
    /// the pattern allows it (none: any type).
    fn rel_visible(&self, r: &str, known: &[String]) -> Option<Expr> {
        let v = &self.scope.types;
        if !known.is_empty() && known.iter().all(|t| v.hidden.contains(t)) {
            return Some(Expr::Bool(false));
        }
        let ty = || call("type", vec![Expr::Var(r.into())]);
        let list = |s: &BTreeSet<String>| Expr::List(s.iter().map(|t| Expr::Str(t.clone())).collect());
        let mut parts = Vec::new();
        if let Some(only) = &v.only {
            if known.is_empty() || !known.iter().all(|t| only.contains(t)) {
                parts.push(Expr::In(Box::new(ty()), Box::new(list(only))));
            }
        }
        if !v.hidden.is_empty() && (known.is_empty() || known.iter().any(|t| v.hidden.contains(t))) {
            parts.push(Expr::Not(Box::new(Expr::In(Box::new(ty()), Box::new(list(&v.hidden))))));
        }
        all_of(parts)
    }

    /// The variable naming a pattern element, given one of the engine's own
    /// if it has none.
    fn named(&mut self, var: &mut Option<String>, what: &str) -> String {
        match var {
            Some(v) => v.clone(),
            None => {
                let v = self.fresh(what);
                *var = Some(v.clone());
                v
            }
        }
    }

    /// Give `path` a variable if it has none, and return the condition that
    /// every node and relationship on it is visible.
    fn path_visible(&mut self, path: &mut PathPattern) -> Result<Option<Expr>, RunError> {
        if !self.scope.rows_restricted() {
            return Ok(None);
        }
        if path.shortest.is_some() {
            return Err(self.row_refused("a shortest path"));
        }
        sometimes!("access.a pattern was held to the visible entities", true);
        // A path of fixed length names each element and holds each to the
        // scope directly — a label or type test the planner already folds
        // into its scans. Only a variable-length hop, whose inner nodes no
        // variable names, needs the whole path.
        if path.hops.iter().all(|(r, _)| r.length.is_none()) {
            let mut parts = Vec::new();
            let x = self.named(&mut path.start.var, "node");
            parts.extend(self.node_visible(&x, &path.start.labels));
            for (rel, node) in path.hops.iter_mut() {
                let r = self.named(&mut rel.var, "rel");
                parts.extend(self.rel_visible(&r, &rel.types));
                let x = self.named(&mut node.var, "node");
                parts.extend(self.node_visible(&x, &node.labels));
            }
            return Ok(all_of(parts));
        }
        let p = match &path.var {
            Some(p) => p.clone(),
            None => {
                let p = self.fresh("path");
                path.var = Some(p.clone());
                p
            }
        };
        let mut parts = Vec::new();
        let x = self.fresh("node");
        if let Some(cond) = self.node_visible(&x, &[]) {
            parts.push(Expr::ListPredicate {
                kind: ListPredicateKind::All,
                var: x,
                source: Box::new(call("nodes", vec![Expr::Var(p.clone())])),
                filter: Box::new(cond),
            });
        }
        if !path.hops.is_empty() {
            let r = self.fresh("rel");
            if let Some(cond) = self.rel_visible(&r, &[]) {
                parts.push(Expr::ListPredicate {
                    kind: ListPredicateKind::All,
                    var: r,
                    source: Box::new(call("relationships", vec![Expr::Var(p)])),
                    filter: Box::new(cond),
                });
            }
        }
        Ok(all_of(parts))
    }

    /// Every path of `pattern` held to visibility; the conjunction.
    fn pattern_visible(&mut self, pattern: &mut Pattern) -> Result<Option<Expr>, RunError> {
        let mut parts = Vec::new();
        for path in &mut pattern.paths {
            self.path_props(path, "an inline property map")?;
            if let Some(c) = self.path_visible(path)? {
                parts.push(c);
            }
        }
        Ok(all_of(parts))
    }

    /// Inline property maps in a pattern are filters (or writes).
    fn path_props(&mut self, path: &mut PathPattern, position: &str) -> Result<(), RunError> {
        let mut maps: Vec<&mut Option<Expr>> = vec![&mut path.start.props];
        for (r, n) in &mut path.hops {
            maps.push(&mut r.props);
            maps.push(&mut n.props);
        }
        self.maps_held(maps, position)
    }

    /// [`Enforcer::path_props`], of the maps it gathers.
    fn maps_held(&mut self, maps: Vec<&mut Option<Expr>>, position: &str) -> Result<(), RunError> {
        for m in maps.into_iter().flatten() {
            if let Expr::Map(entries) = m {
                for (k, v) in entries.iter_mut() {
                    if self.denied(k) {
                        return Err(self.prop_refused(k, position));
                    }
                    self.expr(v, Ctx::Value)?;
                }
            } else {
                if !self.scope.denied_props.is_empty() {
                    return Err(refuse(format!(
                        "a property map given by a parameter is refused to a session that may not \
                         read some properties: it could name one ({position})"
                    )));
                }
                self.expr(m, Ctx::Value)?;
            }
        }
        Ok(())
    }

    /// A MATCH of repeated paths. Its maps and conditions are held as a `MATCH`'s are.
    /// What it may walk over is held AS IT WALKS ([`PathSight`]), not on the finished
    /// paths: a selector chooses among what the session sees, where a test of what it
    /// chose would drop a path over a hidden node and leave a longer visible one
    /// untold, and a repeated part's condition is asked of no node the session may not
    /// see.
    fn match_paths(&mut self, m: &mut MatchPaths) -> Result<(), RunError> {
        for p in &mut m.paths {
            if let Some(PathSelector::Paths(k) | PathSelector::Lengths(k)) = &mut p.selector {
                self.expr(k, Ctx::Value)?;
            }
            let mut maps: Vec<&mut Option<Expr>> = vec![&mut p.start.props];
            let mut wheres: Vec<&mut Expr> = Vec::new();
            for (step, node) in &mut p.steps {
                match step {
                    PathStep::Hop(r) => {
                        maps.push(&mut r.props);
                        wheres.extend(r.each.iter_mut().map(|(_, e)| e));
                    }
                    PathStep::Group(g) => {
                        let g = g.as_mut();
                        maps.push(&mut g.start.props);
                        for (r, n) in &mut g.hops {
                            maps.push(&mut r.props);
                            maps.push(&mut n.props);
                            wheres.extend(r.each.iter_mut().map(|(_, e)| e));
                        }
                        wheres.extend(g.where_.iter_mut());
                    }
                }
                maps.push(&mut node.props);
            }
            wheres.extend(p.where_.iter_mut());
            self.maps_held(maps, "an inline property map")?;
            for w in wheres {
                self.expr(w, Ctx::Value)?;
            }
        }
        if let Some(w) = m.where_.as_mut() {
            self.expr(w, Ctx::Value)?;
        }
        if self.scope.rows_restricted() {
            sometimes!("access.a pattern was held to the visible entities", true);
            let (n, r) = (self.fresh("node"), self.fresh("rel"));
            let node = self.node_visible(&n, &[]).map(|e| (n, e));
            let rel = self.rel_visible(&r, &[]).map(|e| (r, e));
            m.seen = Some(PathSight { node, rel });
        }
        Ok(())
    }

    fn query(&mut self, q: &mut Query, top: bool) -> Result<(), RunError> {
        let graph = self.graph;
        match q {
            Query::Single(s) => {
                if crate::federation::elsewhere(graph, s).is_none() {
                    self.single(s, top)?;
                }
            }
            Query::Union { arms, .. } => {
                for a in arms.iter_mut() {
                    if crate::federation::elsewhere(graph, a).is_none() {
                        self.single(a, top)?;
                    }
                }
            }
        }
        Ok(())
    }

    fn single(&mut self, q: &mut SingleQuery, top: bool) -> Result<(), RunError> {
        let last = q.clauses.len().saturating_sub(1);
        for (i, c) in q.clauses.iter_mut().enumerate() {
            let final_return = top && i == last;
            self.clause(c, final_return)?;
        }
        Ok(())
    }

    fn clause(&mut self, c: &mut Clause, final_return: bool) -> Result<(), RunError> {
        let rows = self.scope.rows_restricted();
        match c {
            Clause::Use { .. } | Clause::Finish => {}
            Clause::Match { pattern, where_, .. } => {
                let cond = self.pattern_visible(pattern)?;
                if let Some(w) = where_.as_mut() {
                    self.expr(w, Ctx::Value)?;
                }
                if let Some(cond) = cond {
                    *where_ = Some(and(where_.take(), cond));
                }
            }
            Clause::Merge { path, on_create, on_match } => {
                if rows {
                    return Err(self.row_refused("MERGE, which would create a duplicate of an entity it cannot see,"));
                }
                self.path_props(path, "MERGE")?;
                self.set_items(on_create)?;
                self.set_items(on_match)?;
            }
            Clause::Create { pattern } => {
                for path in &mut pattern.paths {
                    self.path_props(path, "CREATE")?;
                    if rows {
                        self.created(path)?;
                    }
                }
            }
            Clause::Set { items } => self.set_items(items)?,
            Clause::Remove { items } => {
                for it in items.iter_mut() {
                    if let RemoveItem::Prop { base, key } = it {
                        if self.denied(key) {
                            return Err(self.prop_refused(key, "REMOVE"));
                        }
                        self.expr(base, Ctx::Value)?;
                    }
                }
            }
            Clause::Delete { detach, exprs } => {
                if *detach && rows {
                    return Err(self.row_refused(
                        "DETACH DELETE, which would delete relationships to entities it cannot see,",
                    ));
                }
                for e in exprs.iter_mut() {
                    self.expr(e, Ctx::Value)?;
                }
            }
            Clause::Foreach { source, updates, .. } => {
                self.expr(source, Ctx::Value)?;
                for u in updates.iter_mut() {
                    self.clause(u, false)?;
                }
            }
            Clause::Unwind { expr, .. } => self.expr(expr, Ctx::Value)?,
            Clause::With { proj, where_ } => {
                self.projection(proj, Ctx::Value)?;
                if let Some(w) = where_.as_mut() {
                    self.expr(w, Ctx::Value)?;
                }
            }
            Clause::Return { proj } => {
                let ctx = if final_return { Ctx::Final } else { Ctx::Value };
                self.projection(proj, ctx)?;
            }
            Clause::MatchPaths(m) => self.match_paths(m)?,
            // Names from a row: not known here, so what is decided of a name
            // here is decided against every one it could be. A name from a
            // parameter stands in its clause by now.
            Clause::Named(n) => {
                for p in &mut n.places {
                    if p.at.is_key() {
                        if !self.scope.denied_props.is_empty() {
                            return Err(refuse(
                                "writing a property named by a row is refused to a session that may not read some \
                                 properties: it could name one"
                                    .into(),
                            ));
                        }
                    } else if rows {
                        return Err(self.row_refused("a label or a type named by a row, which could be one it does not see,"));
                    }
                    // A property this session may not read names nothing:
                    // refused before the row is asked.
                    self.expr(&mut p.name, Ctx::Value)?;
                }
                self.clause(&mut n.clause, false)?;
            }
            Clause::CallSubquery { query, batches, .. } => {
                for e in batches.iter_mut().flat_map(|b| b.exprs_mut()) {
                    self.expr(e, Ctx::Value)?;
                }
                self.query(query, false)?;
            }
            Clause::Search(s) => {
                // It binds rows no pattern matched, from an index whose
                // properties this visitor cannot see from the statement:
                // refused, fail-closed, to a session that sees only some rows
                // or may not read some property, and told which it is.
                if rows {
                    return Err(self.row_refused("SEARCH, which returns what no pattern bound from what its index covers,"));
                }
                if !self.scope.denied_props.is_empty() {
                    sometimes!("access.a shape a restricted session cannot hold was refused", true);
                    return Err(refuse(
                        "SEARCH, which reads whatever its index covers, is refused to a session that may not read \
                         every property"
                            .into(),
                    ));
                }
                self.expr(&mut s.query, Ctx::Value)?;
                for f in s.filters.iter_mut() {
                    self.expr(&mut f.operand, Ctx::Value)?;
                }
                if let Some(e) = s.skip.as_mut() {
                    self.expr(e, Ctx::Value)?;
                }
                self.expr(&mut s.limit, Ctx::Value)?;
                if let Some(e) = s.post.as_mut() {
                    self.expr(e, Ctx::Value)?;
                }
            }
            Clause::CallProcedure { name, args, where_, .. } => {
                // One that acts on the whole server returns nothing of the
                // graph — its caller's authorization is the server
                // administrator's role, not a grant here — so a session that
                // sees none of the graph may still call it.
                let server = engram_proc::lookup(name).is_some_and(|p| p.scope == engram_proc::Scope::Server);
                // One that runs a statement text (`engram.snapshot.run`)
                // returns that statement's rows, and the statement is held to
                // this scope as it runs — rewritten by this enforcer like any
                // other — so its rows are what its own patterns bound.
                let inner = engram_proc::lookup(name)
                    .is_some_and(|p| matches!(p.properties, engram_proc::PropertyReads::InnerStatement(_)));
                // One that returns entities read as `RETURN n` reads them —
                // an export — holds each to this scope as it reads it
                // (`Graph::export_scope`): a hidden label or type refused by
                // name, a hidden entity left out, as a pattern would bind it.
                let held = engram_proc::lookup(name)
                    .is_some_and(|p| p.properties == engram_proc::PropertyReads::AsReturned);
                if rows && !server && !inner && !held {
                    // Refused by name: one that may read any property for
                    // that, as under any scope (`hold_procedure`), and any
                    // other for the rows it returns.
                    let sig = engram_proc::lookup(name);
                    if let Some(sig) = sig {
                        hold_procedure(sig)?;
                    }
                    let shown = sig.map_or(name.as_str(), |p| p.display);
                    return Err(self.row_refused(&format!("`{shown}`, a procedure, which returns what no pattern bound,")));
                }
                for a in args.iter_mut() {
                    self.expr(a, Ctx::Value)?;
                }
                if let Some(w) = where_.as_mut() {
                    self.expr(w, Ctx::Value)?;
                }
            }
        }
        Ok(())
    }

    /// A `CREATE` path in a row-restricted session makes only what the
    /// session can then see.
    fn created(&mut self, path: &PathPattern) -> Result<(), RunError> {
        let nodes = std::iter::once(&path.start).chain(path.hops.iter().map(|(_, n)| n));
        for n in nodes {
            // A node pattern with labels is a new node; one without labels
            // is a variable bound earlier, or a new unlabeled node — which a
            // session that sees only some labels could not see.
            let new_unlabeled = n.labels.is_empty() && n.var.is_none();
            if (!n.labels.is_empty() && !self.scope.labels.sees(&n.labels))
                || (new_unlabeled && self.scope.labels.only.is_some())
            {
                return Err(self.row_refused("creating a node this session could not then see"));
            }
        }
        for (r, _) in &path.hops {
            if !r.types.is_empty() && !self.scope.types.sees(&r.types) {
                return Err(self.row_refused("creating a relationship this session could not then see"));
            }
        }
        Ok(())
    }

    fn set_items(&mut self, items: &mut [SetItem]) -> Result<(), RunError> {
        for it in items.iter_mut() {
            match it {
                SetItem::Prop { base, key, value } => {
                    if self.denied(key) {
                        return Err(self.prop_refused(key, "SET"));
                    }
                    self.expr(base, Ctx::Value)?;
                    self.expr(value, Ctx::Value)?;
                }
                SetItem::Replace { value, .. } => {
                    if !self.scope.denied_props.is_empty() {
                        return Err(refuse(
                            "`SET n = …` replaces every property, including ones this session may \
                             not read, and is refused to it"
                                .into(),
                        ));
                    }
                    self.expr(value, Ctx::Value)?;
                }
                SetItem::Merge { value, .. } => match value {
                    Expr::Map(entries) => {
                        for (k, v) in entries.iter_mut() {
                            if self.denied(k) {
                                return Err(self.prop_refused(k, "SET"));
                            }
                            self.expr(v, Ctx::Value)?;
                        }
                    }
                    other => {
                        if !self.scope.denied_props.is_empty() {
                            return Err(refuse(
                                "`SET n += …` of a map the statement does not spell out is refused \
                                 to a session that may not read some properties: it could name one"
                                    .into(),
                            ));
                        }
                        self.expr(other, Ctx::Value)?;
                    }
                },
                SetItem::Labels { labels, .. } => {
                    if labels.iter().any(|l| self.scope.labels.hidden.contains(l)) {
                        return Err(self.row_refused("setting a label that hides the node from it"));
                    }
                }
            }
        }
        Ok(())
    }

    fn projection(&mut self, proj: &mut Projection, ctx: Ctx) -> Result<(), RunError> {
        for it in proj.items.iter_mut() {
            self.expr(&mut it.expr, ctx)?;
        }
        // Ordering by a value reveals it, whatever the projection shows.
        for o in proj.order.iter_mut() {
            self.expr(&mut o.expr, Ctx::Value)?;
        }
        if let Some(s) = proj.skip.as_mut() {
            self.expr(s, Ctx::Value)?;
        }
        if let Some(l) = proj.limit.as_mut() {
            self.expr(l, Ctx::Value)?;
        }
        Ok(())
    }

    fn expr(&mut self, e: &mut Expr, ctx: Ctx) -> Result<(), RunError> {
        crate::cancel::check()?;
        let no_denials = self.scope.denied_props.is_empty();
        match e {
            Expr::Prop(base, key) => {
                if self.denied(key) {
                    if ctx == Ctx::Final {
                        sometimes!("access.a denied property read as absent", true);
                        *e = Expr::Null;
                        return Ok(());
                    }
                    return Err(self.prop_refused(key, "this position"));
                }
                self.expr(base, ctx)
            }
            Expr::Index(base, key) => {
                match key.as_ref() {
                    Expr::Str(k) if self.denied(k) => {
                        if ctx == Ctx::Final {
                            *e = Expr::Null;
                            return Ok(());
                        }
                        let k = k.clone();
                        return Err(self.prop_refused(&k, "this position"));
                    }
                    Expr::Str(_) | Expr::Int(_) => {}
                    _ if !no_denials => {
                        return Err(refuse(
                            "a property looked up by a computed name is refused to a session that \
                             may not read some properties: it could be one of them"
                                .into(),
                        ));
                    }
                    _ => {}
                }
                self.expr(base, ctx)?;
                self.expr(key, Ctx::Value)
            }
            Expr::MapProjection { of, items } => {
                self.expr(of, ctx)?;
                for it in items.iter_mut() {
                    match it {
                        MapProjectionItem::Property(k) if self.denied(k) => {
                            if ctx == Ctx::Final {
                                *it = MapProjectionItem::Entry(k.clone(), Expr::Null);
                            } else {
                                let k = k.clone();
                                return Err(self.prop_refused(&k, "this position"));
                            }
                        }
                        MapProjectionItem::Entry(_, x) => self.expr(x, ctx)?,
                        _ => {}
                    }
                }
                Ok(())
            }
            Expr::Call { name, args, .. } => {
                // An aggregate folds values across rows: a denied property in
                // one would answer from it, not show it absent.
                let inner = if engram_cypher::eval::is_aggregate_fn(&name.to_lowercase()) {
                    Ctx::Value
                } else {
                    ctx
                };
                for a in args.iter_mut() {
                    self.expr(a, inner)?;
                }
                Ok(())
            }
            Expr::PatternPredicate(path) => {
                self.path_props(path, "a pattern predicate")?;
                if let Some(cond) = self.path_visible(path)? {
                    let path = path.as_ref().clone();
                    *e = Expr::ExistsSub(Box::new(SubqueryBody::Pattern {
                        pattern: Pattern { paths: vec![path] },
                        where_: Some(cond),
                        bare: true,
                    }));
                }
                Ok(())
            }
            Expr::PatternComp { path, filter, map } => {
                self.path_props(path, "a pattern comprehension")?;
                if let Some(f) = filter.as_mut() {
                    self.expr(f, Ctx::Value)?;
                }
                if let Some(cond) = self.path_visible(path)? {
                    let f = filter.take().map(|b| *b);
                    *filter = Some(Box::new(and(f, cond)));
                }
                self.expr(map, ctx)
            }
            Expr::ExistsSub(body) | Expr::CountSub(body) => match body.as_mut() {
                SubqueryBody::Pattern { pattern, where_, bare: _ } => {
                    let cond = self.pattern_visible(pattern)?;
                    if let Some(w) = where_.as_mut() {
                        self.expr(w, Ctx::Value)?;
                    }
                    if let Some(cond) = cond {
                        *where_ = Some(and(where_.take(), cond));
                    }
                    Ok(())
                }
                SubqueryBody::Query(q) => self.single(q, false),
            },
            // Its RETURN is no statement's last, wherever the list goes: what
            // it may not read is refused, as in a CALL's body.
            Expr::RowsSub(body) => self.query(&mut body.query, false),
            Expr::ListComp { source, filter, map, .. } => {
                self.expr(source, Ctx::Value)?;
                if let Some(f) = filter.as_mut() {
                    self.expr(f, Ctx::Value)?;
                }
                if let Some(m) = map.as_mut() {
                    self.expr(m, ctx)?;
                }
                Ok(())
            }
            Expr::ListPredicate { source, filter, .. } => {
                self.expr(source, Ctx::Value)?;
                self.expr(filter, Ctx::Value)
            }
            Expr::Reduce { init, source, step, .. } => {
                self.expr(init, ctx)?;
                self.expr(source, Ctx::Value)?;
                self.expr(step, ctx)
            }
            Expr::Case { subject, arms, otherwise } => {
                if let Some(s) = subject.as_mut() {
                    self.expr(s, ctx)?;
                }
                for (w, t) in arms.iter_mut() {
                    self.expr(w, ctx)?;
                    self.expr(t, ctx)?;
                }
                if let Some(o) = otherwise.as_mut() {
                    self.expr(o, ctx)?;
                }
                Ok(())
            }
            Expr::Slice { of, from, to } => {
                self.expr(of, ctx)?;
                if let Some(f) = from.as_mut() {
                    self.expr(f, Ctx::Value)?;
                }
                if let Some(t) = to.as_mut() {
                    self.expr(t, Ctx::Value)?;
                }
                Ok(())
            }
            Expr::List(xs) => xs.iter_mut().try_for_each(|x| self.expr(x, ctx)),
            Expr::Map(kv) => kv.iter_mut().try_for_each(|(_, x)| self.expr(x, ctx)),
            Expr::Bin(_, a, b) | Expr::And(a, b) | Expr::Or(a, b) | Expr::Xor(a, b) | Expr::In(a, b) => {
                self.expr(a, ctx)?;
                self.expr(b, ctx)
            }
            Expr::Not(a) | Expr::Neg(a) => self.expr(a, ctx),
            Expr::IsNull { of, .. } => self.expr(of, ctx),
            Expr::HasLabels { of, .. } => self.expr(of, ctx),
            Expr::Null
            | Expr::Bool(_)
            | Expr::Int(_)
            | Expr::Float(_)
            | Expr::Str(_)
            | Expr::Param(_)
            | Expr::Var(_) => Ok(()),
        }
    }
}

// ─── D3 registration ────────────────────────────────────────────────────────

/// Authorization below the statement, as a registered subsystem.
pub struct AccessControl;

impl Subsystem for AccessControl {
    const NAME: &'static str = "access";

    fn register() -> Registration {
        Registration::new()
            .crash_point("access.between_holding_a_statement_to_its_scope_and_running_it")
            .sometimes("access.a pattern was held to the visible entities")
            .sometimes("access.a denied property read as absent")
            .sometimes("access.a use of a denied property was refused")
            .sometimes("access.a shape a restricted session cannot hold was refused")
            .counter("access.statements held to a scope")
            .counter("access.denied properties dropped from a value")
            .sometimes("access.a write the session's scope does not cover was refused")
            // A call that may read any property, refused to any scope (M10).
            .sometimes("access.a call that may read any property was refused to a scoped session")
            .counter("access.a hidden node reached by id read as null")
            .counter("access.entity parameters refused")
            .counter("access.writes held to a scope")
            .counter("access.writes refused")
            .counter("access.procedure calls refused for an encrypted property they would read")
            .gate(Gate::new(
                "a hidden label's node is bound by no pattern, whichever planner answers",
                Canary::new("g2-an-anonymous-node-is-not-held-to-the-scope"),
            ))
            .gate(Gate::new(
                "an entity a caller passes to a statement that hides rows is refused by name, never bound",
                Canary::new("g1-an-entity-parameter-is-taken-under-a-scope-that-hides-rows"),
            ))
            .gate(
                Gate::new(
                    "every mutation primitive holds its target to the statement's write scope, and refuses by name",
                    Canary::new("g2-set-prop-skips-the-write-choke-point"),
                )
                .and_canary(Canary::new("g2-a-scope-without-delete-deletes")),
            )
            .gate(Gate::new(
                "a denied property never leaves the engine",
                Canary::new("g2-a-node-value-keeps-its-denied-property"),
            ))
            .gate(Gate::new(
                "a denied property in a filter is refused by name, never silently nulled",
                Canary::new("g2-a-denied-property-in-a-filter-reads-as-null"),
            ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Five labels, three relationship types and three properties, by token.
    const LABELS: [&str; 5] = ["A", "B", "C", "D", "E"];
    const TYPES: [&str; 3] = ["R", "S", "T"];
    const PROPS: [&str; 3] = ["p", "q", "z"];

    struct Dict;

    impl TokenNames for Dict {
        fn dictionary(&self) -> u64 {
            u64::MAX
        }
        fn label_name(&self, t: u32) -> Result<String, crate::GraphError> {
            Ok(LABELS[t as usize].into())
        }
        fn type_name(&self, t: u32) -> Result<String, crate::GraphError> {
            Ok(TYPES[t as usize].into())
        }
        fn prop_name(&self, t: u32) -> Result<String, crate::GraphError> {
            Ok(PROPS[t as usize].into())
        }
    }

    /// A seeded generator: the test is deterministic.
    struct Rng(u64);

    impl Rng {
        fn next(&mut self) -> u64 {
            self.0 ^= self.0 << 13;
            self.0 ^= self.0 >> 7;
            self.0 ^= self.0 << 17;
            self.0
        }
        fn below(&mut self, n: u64) -> u64 {
            self.next() % n
        }
        fn subset(&mut self, of: &[&str]) -> BTreeSet<String> {
            of.iter().filter(|_| self.below(3) == 0).map(|s| s.to_string()).collect()
        }
        fn tokens(&mut self, n: u32) -> Vec<u32> {
            (0..n).filter(|_| self.below(2) == 0).collect()
        }
        fn visibility(&mut self, of: &[&str]) -> Visibility {
            let only = if self.below(2) == 0 { Some(self.subset(of)) } else { None };
            Visibility { only, hidden: self.subset(of) }
        }
    }

    fn named(ts: &[u32]) -> Vec<String> {
        ts.iter().map(|t| LABELS[*t as usize].to_string()).collect()
    }

    fn type_named(t: u32) -> [String; 1] {
        [TYPES[t as usize].to_string()]
    }

    enum Op {
        CreateNode(Vec<u32>, &'static str),
        CreateRel(u32, [Vec<u32>; 2], &'static str),
        SetNode(Vec<u32>, &'static str),
        SetRel(u32, [Vec<u32>; 2], &'static str),
        Label(Vec<u32>, Vec<u32>, bool),
        DeleteNode(Vec<u32>),
        DeleteRel(u32, [Vec<u32>; 2]),
    }

    /// The rule the choke point implements, by name — what it decided before
    /// it decided by tokens.
    fn by_name(read: Option<&AccessScope>, write: Option<&WriteScope>, op: &Op) -> bool {
        let prop_ok = |w: &WriteScope, k: &str| !w.denied_props.contains(k);
        let rel_seen = |r: &AccessScope, t: u32, ends: &[Vec<u32>; 2]| {
            r.types.sees(&type_named(t)) && r.labels.sees(&named(&ends[0])) && r.labels.sees(&named(&ends[1]))
        };
        match op {
            Op::CreateNode(ls, k) | Op::SetNode(ls, k) => {
                let ls = named(ls);
                read.is_none_or(|r| r.labels.sees(&ls)) && write.is_none_or(|w| w.labels.sees(&ls) && prop_ok(w, k))
            }
            Op::CreateRel(t, ends, k) | Op::SetRel(t, ends, k) => {
                read.is_none_or(|r| rel_seen(r, *t, ends))
                    && write.is_none_or(|w| w.types.sees(&type_named(*t)) && prop_ok(w, k))
            }
            Op::Label(now, changed, adding) => {
                let (now, changed) = (named(now), named(changed));
                let mut after = now.clone();
                if *adding {
                    after.extend(changed.iter().filter(|l| !now.contains(l)).cloned());
                } else {
                    after.retain(|l| !changed.contains(l));
                }
                // With nothing to decide on the node, a label change is not asked.
                let nothing = read.is_none() && write.is_none_or(|w| w.labels.is_all() && w.types.is_all());
                nothing
                    || (read.is_none_or(|r| r.labels.sees(&now) && (!*adding || r.labels.sees(&after)))
                        && write.is_none_or(|w| {
                            w.labels.sees(&now)
                                && !changed.iter().any(|l| w.labels.hidden.contains(l))
                                && w.labels.sees(&after)
                        }))
            }
            Op::DeleteNode(ls) => {
                let ls = named(ls);
                read.is_none_or(|r| r.labels.sees(&ls))
                    && write.is_none_or(|w| w.may_delete && !ls.iter().any(|l| w.labels.hidden.contains(l)))
            }
            Op::DeleteRel(t, ends) => {
                read.is_none_or(|r| rel_seen(r, *t, ends))
                    && write.is_none_or(|w| w.may_delete && !w.types.hidden.contains(TYPES[*t as usize]))
            }
        }
    }

    /// The op through the choke point, its target as a primitive reads it.
    fn by_token(op: &Op) -> bool {
        let node = |ls: &[u32]| if target_checked() { Target::Node { labels: ls.to_vec() } } else { Target::Unread };
        let ends_of = |ends: &[Vec<u32>; 2]| if ends_checked() { Some(ends.clone()) } else { None };
        let rel = |t: u32, ends: &[Vec<u32>; 2]| {
            if target_checked() { Target::Rel { rel_type: t, ends: ends_of(ends) } } else { Target::Unread }
        };
        let props = |k: &str| [(k.to_string(), Value::Int(1))].into_iter().collect::<BTreeMap<_, _>>();
        let r = match op {
            Op::CreateNode(ls, k) => authorize_write(WriteOp::CreateNode { labels: &named(ls), props: &props(k) }, &Dict),
            Op::CreateRel(t, ends, k) => authorize_write(
                WriteOp::CreateRel { rel_type: TYPES[*t as usize], ends: ends_of(ends), props: &props(k) },
                &Dict,
            ),
            Op::SetNode(ls, k) => authorize_write(WriteOp::SetProp { target: &node(ls), key: k }, &Dict),
            Op::SetRel(t, ends, k) => authorize_write(WriteOp::SetProp { target: &rel(*t, ends), key: k }, &Dict),
            Op::Label(now, changed, adding) => {
                let (target, labels) = (node(now), named(changed));
                if *adding {
                    authorize_write(WriteOp::AddLabels { target: &target, labels: &labels }, &Dict)
                } else {
                    authorize_write(WriteOp::RemoveLabels { target: &target, labels: &labels }, &Dict)
                }
            }
            Op::DeleteNode(ls) => authorize_write(WriteOp::Delete { target: &node(ls) }, &Dict),
            Op::DeleteRel(t, ends) => authorize_write(WriteOp::Delete { target: &rel(*t, ends) }, &Dict),
        };
        if let Err(e) = &r {
            assert!(matches!(e, crate::GraphError::Forbidden(_)), "a refusal is Forbidden: {e:?}");
        }
        r.is_ok()
    }

    /// The choke point decides on the store's tokens, and on a memo of what
    /// each token's name is and what the scopes say of it (budget RP1). Over
    /// seeded scopes and targets — many writes to one installation, so the
    /// memo is read as well as filled — it decides exactly what the rule by
    /// name decides.
    #[test]
    fn the_choke_point_decides_by_token_what_the_rule_decides_by_name() {
        let mut rng = Rng(0x9E37_79B9_7F4A_7C15);
        let (mut refused, mut admitted) = (0, 0);
        for _ in 0..600 {
            let read = if rng.below(3) != 0 {
                Some(AccessScope { labels: rng.visibility(&LABELS), types: rng.visibility(&TYPES), denied_props: BTreeSet::new() })
            } else {
                None
            };
            let write = if rng.below(4) != 0 {
                Some(WriteScope {
                    labels: rng.visibility(&LABELS),
                    types: rng.visibility(&TYPES),
                    denied_props: rng.subset(&["p", "q"]),
                    may_delete: rng.below(2) == 0,
                })
            } else {
                None
            };
            let held_read = read.as_ref().filter(|s| s.rows_restricted());
            let held_write = write.as_ref().filter(|w| !w.is_unrestricted());
            with_access(read.clone().map(Arc::new), || {
                with_write_scope(write.clone().map(Arc::new), || {
                    for _ in 0..12 {
                        let key = ["p", "q", "z"][rng.below(3) as usize];
                        let t = rng.below(3) as u32;
                        let ends = [rng.tokens(5), rng.tokens(5)];
                        let op = match rng.below(7) {
                            0 => Op::CreateNode(rng.tokens(5), key),
                            1 => Op::CreateRel(t, ends, key),
                            2 => Op::SetNode(rng.tokens(5), key),
                            3 => Op::SetRel(t, ends, key),
                            4 => Op::Label(rng.tokens(5), rng.tokens(5), rng.below(2) == 0),
                            5 => Op::DeleteNode(rng.tokens(5)),
                            _ => Op::DeleteRel(t, ends),
                        };
                        if !writes_checked() {
                            // Unrestricted: no primitive asks.
                            assert!(held_read.is_none() && held_write.is_none());
                            continue;
                        }
                        let want = by_name(held_read, held_write, &op);
                        assert_eq!(by_token(&op), want, "read {held_read:?}, write {held_write:?}");
                        if want {
                            admitted += 1;
                        } else {
                            refused += 1;
                        }
                    }
                })
            });
        }
        assert!(refused > 500 && admitted > 500, "both outcomes are exercised: {refused} refused, {admitted} admitted");
    }

    /// What a transaction's buffered writes change, by token, as a `COMMIT`
    /// reads it from the buffer and the snapshot.
    #[derive(Debug)]
    enum Net {
        NodeCreated(Vec<u32>, Vec<u32>),
        NodeWritten(Vec<u32>, Vec<u32>, Vec<u32>),
        NodeDeleted(Vec<u32>),
        RelCreated(u32, Vec<u32>),
        RelWritten(u32, Vec<u32>),
        RelDeleted(u32),
    }

    impl Net {
        fn change(&self) -> Change<'_> {
            match self {
                Net::NodeCreated(labels, props) => Change::NodeCreated { labels, props },
                Net::NodeWritten(before, after, props) => Change::NodeWritten { before, after, props },
                Net::NodeDeleted(labels) => Change::NodeDeleted { labels },
                Net::RelCreated(t, props) => Change::RelCreated { rel_type: *t, props },
                Net::RelWritten(t, props) => Change::RelWritten { rel_type: *t, props },
                Net::RelDeleted(t) => Change::RelDeleted { rel_type: *t },
            }
        }
    }

    /// Whether the write scope `w` admits the writes that made `net`, as the
    /// choke point decides each by name ([`by_name`]): a creation is a create
    /// setting each property it holds; a write is a set of each property it
    /// changed on the node as it was, and, when its labels changed, the label
    /// change itself — one the choke point decides as a write, when only
    /// added or only removed, and otherwise by the same rule over both.
    fn net_by_name(w: &WriteScope, net: &Net) -> bool {
        let ok = |op: Op| by_name(None, Some(w), &op);
        let each = |props: &[u32], op: &dyn Fn(&'static str) -> Op| {
            if props.is_empty() {
                // A property nothing denies: what is decided is the entity.
                ok(op("z"))
            } else {
                props.iter().all(|p| ok(op(PROPS[*p as usize])))
            }
        };
        let no_ends = || [Vec::new(), Vec::new()];
        match net {
            Net::NodeCreated(ls, ps) => each(ps, &|k| Op::CreateNode(ls.clone(), k)),
            Net::NodeWritten(before, after, ps) => {
                let gained: Vec<u32> = after.iter().filter(|t| !before.contains(t)).copied().collect();
                let lost: Vec<u32> = before.iter().filter(|t| !after.contains(t)).copied().collect();
                let relabel = match (gained.is_empty(), lost.is_empty()) {
                    (true, true) => true,
                    (false, true) => ok(Op::Label(before.clone(), gained, true)),
                    (true, false) => ok(Op::Label(before.clone(), lost, false)),
                    (false, false) => {
                        let (b, a) = (named(before), named(after));
                        let changed = named(&gained).into_iter().chain(named(&lost));
                        w.labels.sees(&b) && w.labels.sees(&a) && !changed.into_iter().any(|l| w.labels.hidden.contains(&l))
                    }
                };
                relabel && each(ps, &|k| Op::SetNode(before.clone(), k))
            }
            Net::NodeDeleted(ls) => ok(Op::DeleteNode(ls.clone())),
            Net::RelCreated(t, ps) => each(ps, &|k| Op::CreateRel(*t, no_ends(), k)),
            Net::RelWritten(t, ps) => each(ps, &|k| Op::SetRel(*t, no_ends(), k)),
            Net::RelDeleted(t) => ok(Op::DeleteRel(*t, no_ends())),
        }
    }

    /// What a transaction's buffered writes change, decided again under a
    /// write scope that came after them, is refused exactly when the choke
    /// point would have refused one of the writes that made it under that
    /// scope (remediation plan M1) — over seeded changes and seeded scopes
    /// after them — and each refusal is the choke point's, `Forbidden`.
    #[test]
    fn a_transactions_changes_are_refused_again_exactly_when_one_of_the_writes_making_them_would_be() {
        let mut rng = Rng(0x2545_F491_4F6C_DD1D);
        let (mut refused, mut admitted) = (0, 0);
        for _ in 0..400 {
            let mut nets = Vec::new();
            for _ in 0..=rng.below(3) {
                let t = rng.below(3) as u32;
                nets.push(match rng.below(6) {
                    0 => Net::NodeCreated(rng.tokens(5), rng.tokens(3)),
                    1 => Net::NodeWritten(rng.tokens(5), rng.tokens(5), rng.tokens(3)),
                    2 => Net::NodeDeleted(rng.tokens(5)),
                    3 => Net::RelCreated(t, rng.tokens(3)),
                    4 => Net::RelWritten(t, rng.tokens(3)),
                    _ => Net::RelDeleted(t),
                });
            }
            for _ in 0..8 {
                let w = WriteScope {
                    labels: rng.visibility(&LABELS),
                    types: rng.visibility(&TYPES),
                    denied_props: rng.subset(&["p", "q"]),
                    may_delete: rng.below(2) == 0,
                };
                let want = nets.iter().all(|n| net_by_name(&w, n));
                let mut check = Recheck::new(&w, &Dict);
                let got = nets.iter().try_for_each(|n| check.decide(n.change()));
                if let Err(e) = &got {
                    assert!(matches!(e, crate::GraphError::Forbidden(_)), "a refusal is Forbidden: {e:?}");
                }
                assert_eq!(got.is_ok(), want, "{w:?}, over {nets:?}: {got:?}");
                if want {
                    admitted += 1;
                } else {
                    refused += 1;
                }
            }
        }
        assert!(refused > 300 && admitted > 300, "both outcomes are exercised: {refused} refused, {admitted} admitted");
    }

    /// A scope that asks about no label and no type names none of the
    /// changes' labels or types, and one that denies no property names none
    /// of their properties: the `COMMIT` reads only the names its scope asks
    /// about.
    #[test]
    fn a_recheck_names_only_what_its_scope_asks_about() {
        struct Unnamed;
        impl TokenNames for Unnamed {
            fn dictionary(&self) -> u64 {
                u64::MAX
            }
            fn label_name(&self, t: u32) -> Result<String, crate::GraphError> {
                panic!("label {t} named for a scope that names no label")
            }
            fn type_name(&self, t: u32) -> Result<String, crate::GraphError> {
                panic!("type {t} named for a scope that names no type")
            }
            fn prop_name(&self, t: u32) -> Result<String, crate::GraphError> {
                panic!("property {t} named for a scope that denies no property")
            }
        }
        let no_delete = WriteScope { may_delete: false, ..WriteScope::default() };
        let mut check = Recheck::new(&no_delete, &Unnamed);
        for net in [
            Net::NodeCreated(vec![0, 1], vec![0]),
            Net::NodeWritten(vec![0], vec![1], vec![1, 2]),
            Net::RelCreated(0, vec![0]),
            Net::RelWritten(1, vec![2]),
        ] {
            assert!(check.decide(net.change()).is_ok(), "{net:?}");
        }
        assert!(check.decide(Net::NodeDeleted(vec![0]).change()).is_err(), "a delete without DELETE is refused");
    }

    /// A procedure whose catalogue entry declares nothing of what it reads is
    /// refused to a statement held to any scope, read or write, and to no
    /// other (remediation plan M10). No catalogue entry is undeclared — the
    /// catalogue test proves it — so the refusal is shown on one built here.
    #[test]
    fn an_undeclared_procedure_is_refused_to_any_scoped_session() {
        use engram_proc::{ProcMode, ProcedureSignature, PropertyReads, Scope};
        let undeclared = ProcedureSignature {
            name: "test.undeclared",
            display: "test.undeclared",
            args: &[],
            outputs: &[],
            mode: ProcMode::Read,
            scope: Scope::Graph,
            properties: PropertyReads::Undeclared,
            description: "",
        };
        assert!(hold_procedure(&undeclared).is_ok(), "no scope, nothing to hold");
        let salary = Arc::new(AccessScope { denied_props: ["salary".to_string()].into(), ..AccessScope::default() });
        let secret = Arc::new(AccessScope {
            labels: Visibility { only: None, hidden: ["Secret".to_string()].into() },
            ..AccessScope::default()
        });
        let no_delete = Arc::new(WriteScope { may_delete: false, ..WriteScope::default() });
        for (what, r) in [
            ("a scope that denies a property", with_access(Some(Arc::clone(&salary)), || hold_procedure(&undeclared))),
            ("a scope that hides a label", with_access(Some(Arc::clone(&secret)), || hold_procedure(&undeclared))),
            ("a write scope", with_write_scope(Some(no_delete), || hold_procedure(&undeclared))),
        ] {
            match r {
                Err(RunError::Forbidden(m)) => assert!(m.contains("does not declare"), "{what}: {m}"),
                other => panic!("{what}: {other:?}"),
            }
        }
        // Declared, the same entry is held by what it declares instead.
        let declared = ProcedureSignature { properties: PropertyReads::NoProperty, ..undeclared };
        assert!(with_access(Some(salary), || hold_procedure(&declared)).is_ok());
    }
}
