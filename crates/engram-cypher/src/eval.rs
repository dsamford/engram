//! The constant evaluator — the expression semantics, independent of any
//! graph. The clause layer will call this with graph values bound; every
//! rule about null, type refusal and overflow is decided HERE, once.

use std::collections::BTreeMap;

use engram_observe::{counted, sometimes};

use crate::ast::{BinOp, Expr};
use crate::json;
use crate::value::{Truth, Value};

/// Why an evaluation refused. Named, positioned at the operator, and never a
/// silent null: null is a VALUE with specified propagation, not an error
/// sink.
#[derive(Debug, Clone, PartialEq)]
pub enum EvalError {
    /// A parameter the call did not supply. Distinct from a parameter
    /// supplied as null — absence is not a value.
    UnknownParam(String),
    /// A variable with no binding in scope.
    UnknownVar(String),
    /// A function the registry does not know.
    UnknownFunction(String),
    /// An aggregate function used where only scalars can appear.
    AggregateInScalarContext(String),
    /// The operands' types do not fit the operator.
    Type {
        /// What was being evaluated.
        what: String,
        /// The offending type(s).
        got: String,
    },
    /// Integer arithmetic overflowed — refused, never wrapped or silently
    /// floated, because a wrapped id is a different id.
    Overflow(&'static str),
    /// Integer division or modulo by zero.
    DivisionByZero,
    /// `=~` could not be compiled or could not be run.
    ///
    /// Carries the pattern, because a regex error with no pattern in it is
    /// unactionable when the pattern came from a parameter.
    Regex {
        /// The pattern that failed.
        pattern: String,
        /// What was wrong with it.
        detail: String,
    },
    /// A graph-dependent expression (`EXISTS {}`, `COUNT {}`, a pattern
    /// comprehension) in a scalar context — the clause interpreter owns
    /// these; refusing by name keeps "unsupported" and "unknown" apart.
    GraphDependent(&'static str),
    /// A function refused its input (wrong arity, malformed JSON…).
    Function {
        /// The function.
        name: String,
        /// Why.
        detail: String,
    },
    /// A service a function depends on could not answer now — an embedding
    /// provider whose circuit is open, that timed out, or that is shedding
    /// load. Unlike [`EvalError::Function`], retrying later can succeed, and
    /// an adapter reports it as such (Bolt: a `TransientError`).
    Unavailable {
        /// The function.
        name: String,
        /// Why — safe to show the client: the provider's own answer stays in
        /// the server's log.
        detail: String,
    },
    /// A property or label read on an entity DELETEd earlier in the same
    /// statement — openCypher `DeletedEntityAccess`. `id()`/`elementId()` stay
    /// legal on a deleted entity, so only the data reads raise this.
    DeletedEntity,
    /// The running statement was told to stop ([`crate::cancel`]): a loop in
    /// the expression saw its flag and stopped where it was. Nothing it
    /// computed is an answer.
    Cancelled,
    /// An expression would hold more values — list values, and strings at one
    /// value per 64 bytes — than the statement's row budget allows one
    /// evaluation ([`ListAllowance`]): refused before `range()` or a string
    /// concatenation builds anything, and as soon as any other list passes it.
    ListBudget {
        /// What would build it: `range() of N values`, `a list comprehension`…
        what: String,
    },
    /// An expression would build a value nested deeper than
    /// [`MAX_VALUE_DEPTH`] — a list in a list in a map in a list…. Refused as
    /// the value is built, because a value that deep cannot be dropped.
    Nesting {
        /// What built it: `a list literal`, `a map literal`…
        what: String,
    },
    /// The lists an evaluation holds took the running statement past its
    /// share of what the server allows statements while what the statements
    /// held together filled it, the most past its share of those the share
    /// could refuse, as the meter the engine installed told it
    /// ([`set_list_meter`]): refused before `range()` builds what it was
    /// told, or as soon as any other list passes it. A transient refusal:
    /// run again once memory comes back.
    StatementMemory {
        /// What the statement held, in MB: its own figure, and no other.
        held_mb: u64,
    },
    /// A refusal the engine made inside a subquery the expression ran — a
    /// use of an entity read from another namespace, a grant the session
    /// lacks — carried out of the expression as itself, so the statement is
    /// refused as it would be outside one. The text is the engine's.
    Forbidden(String),
    /// An entity a subquery of the expression had matched and could not read
    /// any more, carried out of the expression as itself (ledger L-2704): what
    /// it was, `node` or `relationship`, and its id. The statement decides
    /// what became of it.
    Gone {
        /// `node` or `relationship`.
        what: &'static str,
        /// Its id.
        id: u64,
    },
}

impl std::fmt::Display for EvalError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            EvalError::UnknownParam(p) => write!(f, "parameter ${p} was not supplied"),
            EvalError::UnknownVar(v) => write!(f, "variable `{v}` is not in scope"),
            EvalError::UnknownFunction(n) => write!(f, "unknown function `{n}()`"),
            EvalError::AggregateInScalarContext(n) => {
                write!(f, "aggregate `{n}()` is not valid in a scalar context")
            }
            EvalError::Type { what, got } => write!(f, "type error in {what}: got {got}"),
            EvalError::Overflow(op) => write!(f, "integer overflow in {op}"),
            EvalError::DivisionByZero => write!(f, "division by zero"),
            EvalError::Regex { pattern, detail } => {
                write!(f, "Invalid Regex: `{pattern}`: {detail}")
            }
            EvalError::GraphDependent(what) => write!(f, "{what} requires a graph context"),
            EvalError::Function { name, detail } => write!(f, "{name}(): {detail}"),
            EvalError::Unavailable { name, detail } => write!(f, "{name}(): {detail}"),
            EvalError::DeletedEntity => {
                write!(f, "cannot read a deleted entity (DeletedEntityAccess)")
            }
            EvalError::Cancelled => write!(f, "the statement was cancelled"),
            EvalError::ListBudget { what } => write!(
                f,
                "{what} would build more values than one expression may under the statement's row budget"
            ),
            EvalError::Nesting { what } => write!(
                f,
                "{what} would build a value nested more than {MAX_VALUE_DEPTH} deep (MAX_VALUE_DEPTH)"
            ),
            EvalError::StatementMemory { held_mb } => write!(
                f,
                "the statement held {held_mb} MB of working memory while the server's statements together held \
                 all it allows them; retry"
            ),
            EvalError::Forbidden(m) => write!(f, "{m}"),
            EvalError::Gone { what, id } => write!(f, "{what} {id} does not exist"),
        }
    }
}

impl std::error::Error for EvalError {}

/// An evaluation scope: parameters (fixed for a statement) and variables
/// (grown by comprehensions, reduce, and — later — the clause pipeline).
#[derive(Clone)]
pub struct Scope<'a> {
    /// `$param` values — BORROWED. The interpreter evaluated every pushed
    /// conjunct, projection item and order key through a scope that
    /// cloned the whole row AND the whole params map first; at 1.16M
    /// per-pair evaluations on one production statement that clone was a
    /// measurable share of the statement. One evaluator, zero clones.
    pub params: &'a BTreeMap<String, Value>,
    /// The row's variable bindings — BORROWED.
    pub vars: &'a crate::bindings::VarMap,
    /// Bindings introduced by the expression itself (comprehension,
    /// reduce and list-predicate variables), layered OVER `vars`: the last
    /// binding of a name wins, so a re-bound accumulator reads correctly.
    pub locals: Vec<(String, Value)>,
    /// Wall-clock epoch milliseconds for `datetime()`/`timestamp()`.
    /// INJECTED (D1: time is a dependency) — absent means the constructors
    /// refuse by name rather than reaching for an ambient clock.
    pub now_ms: Option<i64>,
    /// Timezone rules, injected the same way. Absent, only what the built-in
    /// fixed table resolves works; named IANA zones refuse by name.
    pub zones: Option<std::sync::Arc<dyn crate::temporal::ZoneProvider>>,
}

static EMPTY_PARAMS: BTreeMap<String, Value> = BTreeMap::new();
static EMPTY_VARS: crate::bindings::VarMap = crate::bindings::VarMap::new();

impl Default for Scope<'static> {
    fn default() -> Self {
        Scope {
            params: &EMPTY_PARAMS,
            vars: &EMPTY_VARS,
            locals: Vec::new(),
            now_ms: None,
            zones: None,
        }
    }
}

impl<'a> Scope<'a> {
    /// A scope over a row and its params, nothing local yet.
    pub fn over(
        params: &'a BTreeMap<String, Value>,
        vars: &'a crate::bindings::VarMap,
        now_ms: Option<i64>,
        zones: Option<std::sync::Arc<dyn crate::temporal::ZoneProvider>>,
    ) -> Self {
        Scope {
            params,
            vars,
            locals: Vec::new(),
            now_ms,
            zones,
        }
    }

    /// A variable: the innermost local of that name, else the row's.
    pub fn var(&self, name: &str) -> Option<&Value> {
        self.locals
            .iter()
            .rev()
            .find(|(n, _)| n == name)
            .map(|(_, v)| v)
            .or_else(|| self.vars.get(name))
    }

    /// A child scope sharing the row and params — what a comprehension
    /// evaluates its body in. Only the locals vector copies.
    pub fn child(&self) -> Scope<'a> {
        Scope {
            params: self.params,
            vars: self.vars,
            locals: self.locals.clone(),
            now_ms: self.now_ms,
            zones: self.zones.clone(),
        }
    }

    /// Bind (or re-bind) a local.
    pub fn bind(&mut self, name: &str, value: Value) {
        if let Some(slot) = self.locals.iter_mut().rev().find(|(n, _)| n == name) {
            slot.1 = value;
        } else {
            self.locals.push((name.to_string(), value));
        }
    }

    /// Every visible binding as an owned map — locals over the row. This
    /// is the ONE place a clone happens, and only a subquery re-entering
    /// the interpreter (which binds a fresh row) asks for it.
    pub fn materialise(&self) -> crate::bindings::VarMap {
        let mut out = self.vars.clone();
        for (n, v) in &self.locals {
            out.insert(n.clone(), v.clone());
        }
        out
    }
}

impl std::fmt::Debug for Scope<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Scope")
            .field("params", &self.params)
            .field("vars", &self.vars)
            .field("locals", &self.locals)
            .field("now_ms", &self.now_ms)
            .field("zones", &self.zones.as_ref().map(|_| "<provider>"))
            .finish()
    }
}

/// Aggregate names — refused in scalar evaluation so `count(x)` outside an
/// aggregation is a NAMED error rather than an unknown function.
const AGGREGATES: &[&str] = &[
    "count",
    "sum",
    "avg",
    "min",
    "max",
    "collect",
    "stdev",
    "stdevp",
    "percentilecont",
    "percentiledisc",
];

/// The list a node was last looked for in, held weakly as a [`ScalarSet`]
/// holds its own, and the ids of its nodes.
type NodeSetMemo = Option<(std::sync::Weak<Vec<Value>>, std::collections::BTreeSet<u64>)>;

std::thread_local! {
    /// What [`in_node_set`] keeps of the last list it looked in.
    static NODE_SET: std::cell::RefCell<NodeSetMemo> = const { std::cell::RefCell::new(None) };
    /// What [`in_scalar_set`] keeps of the lists it looks in.
    static SCALAR_SETS: std::cell::RefCell<Vec<ScalarSet>> = const { std::cell::RefCell::new(Vec::new()) };
}

/// Lets go of what this thread keeps of the lists `IN` was asked over: the
/// engine asks it as a statement ends.
pub fn let_go_of_list_memos() {
    drop(NODE_SET.try_with(|m| m.borrow_mut().take()));
    drop(SCALAR_SETS.try_with(|m| std::mem::take(&mut *m.borrow_mut())));
}

/// Membership of a NODE in an all-node list, by id, or `None` when the list is
/// not all nodes and the caller must fall back to the scan.
///
/// One cached entry, because the shape this exists for tests one list against
/// every row of a stream; a second list in the same position would simply
/// replace it rather than thrash, since the cost recovered is the whole scan.
fn in_node_set(items: &std::sync::Arc<Vec<Value>>, needle: u64) -> Option<bool> {
    // an empty list is `false` by the scan anyway, and caching it buys nothing
    if items.is_empty() {
        return None;
    }
    NODE_SET.with(|m| {
        let mut m = m.borrow_mut();
        if !matches!(&*m, Some((held, _)) if std::ptr::eq(held.as_ptr(), std::sync::Arc::as_ptr(items))) {
            let mut set = std::collections::BTreeSet::new();
            for it in items.iter() {
                match it {
                    Value::Node { id, .. } => {
                        set.insert(*id);
                    }
                    // not all nodes: do not cache, and let the caller scan
                    _ => return None,
                }
            }
            counted!("cypher.IN hoisted a node list to a set");
            *m = Some((std::sync::Arc::downgrade(items), set));
        }
        let (_, set) = m.as_ref().expect("just populated");
        Some(set.contains(&needle))
    })
}

/// The fewest items a held list has before a scalar needle is looked up in
/// its sorted values rather than compared with each (ledger L-2308). Below
/// it the scan costs what the lookup does, and nothing is built.
const IN_SCALAR_SET_FROM: usize = 16;

/// How many held lists a thread keeps sorted values for at once: a row that
/// tests a value against several lists does not rebuild them in turn.
const IN_SCALAR_SETS_HELD: usize = 4;

/// A held list's scalars, sorted for lookups under `eq3`'s equality (ledger
/// L-2308). Every other item is left out: a value that is not a boolean,
/// a number or a string is never equal to one (`eq3`'s last arm).
struct ScalarSet {
    /// The list it was built from, held weakly: a memo never keeps a list
    /// alive. A list is found by its address alone, with no count touched
    /// (parallel workers share one): while this is held its allocation is
    /// never reused, and a list changed in place (`Arc::make_mut` with no
    /// other strong holder) moves to another, so an address that matches is
    /// this list, unchanged.
    list: std::sync::Weak<Vec<Value>>,
    /// The strings, as their places in the list, sorted by their text.
    strs: Vec<u32>,
    /// The integers, sorted.
    ints: Vec<i64>,
    /// The floats but NaN, plus zero (minus zero is zero), by their bits,
    /// sorted: two such floats are equal exactly where their bits are.
    floats: Vec<u64>,
    /// Whether the list holds false, and true.
    bools: [bool; 2],
    /// Whether the list holds a null: a needle no item equals is then
    /// unknown, not false.
    null: bool,
}

impl ScalarSet {
    /// `None` for a list too long to number its items in a `u32`.
    fn of(items: &std::sync::Arc<Vec<Value>>) -> Option<ScalarSet> {
        u32::try_from(items.len()).ok()?;
        let mut s = ScalarSet {
            list: std::sync::Arc::downgrade(items),
            strs: Vec::new(),
            ints: Vec::new(),
            floats: Vec::new(),
            bools: [false; 2],
            null: false,
        };
        for (i, item) in items.iter().enumerate() {
            match item {
                Value::Null => s.null = true,
                Value::Bool(b) => s.bools[usize::from(*b)] = true,
                Value::Int(n) => s.ints.push(*n),
                Value::Float(f) if f.is_nan() => {}
                Value::Float(f) => s.floats.push((*f + 0.0).to_bits()),
                Value::Str(_) => s.strs.push(i as u32),
                _ => {}
            }
        }
        s.ints.sort_unstable();
        s.floats.sort_unstable();
        s.strs.sort_unstable_by(|a, b| scalar_str(items, *a).cmp(scalar_str(items, *b)));
        Some(s)
    }

    /// Whether some item `eq3` calls equal to `needle`; `None` for a needle
    /// that is not a boolean, a number or a string. An integer and a float
    /// are equal exactly where `eq3` says (ledger L-2314,
    /// [`Value::int_against_float`]): an integer is among the floats only as
    /// the float that is it — the one it converts to, where that converts
    /// back to it (i64::MAX is 2^63, as the saturating cast takes 2^63) — and
    /// a float among the integers only where it is integral and in range.
    fn holds(&self, items: &[Value], needle: &Value) -> Option<bool> {
        Some(match needle {
            Value::Str(t) => self
                .strs
                .binary_search_by(|i| scalar_str(items, *i).cmp(t.as_str()))
                .is_ok(),
            Value::Int(n) => {
                let f = *n as f64;
                self.ints.binary_search(n).is_ok()
                    || (f as i64 == *n && self.floats.binary_search(&(f + 0.0).to_bits()).is_ok())
            }
            Value::Float(f) if f.is_nan() => false,
            Value::Float(f) => {
                let bits = (*f + 0.0).to_bits();
                self.floats.binary_search(&bits).is_ok()
                    || (*f == f.trunc()
                        && *f >= i64::MIN as f64
                        && *f <= i64::MAX as f64
                        && self.ints.binary_search(&(*f as i64)).is_ok())
            }
            Value::Bool(b) => self.bools[usize::from(*b)],
            _ => return None,
        })
    }
}

/// The text of the string at `i` of a list a [`ScalarSet`] was built from;
/// it numbered strings alone.
fn scalar_str(items: &[Value], i: u32) -> &str {
    match items.get(i as usize) {
        Some(Value::Str(s)) => s.as_str(),
        _ => "",
    }
}

/// `needle IN items` for a scalar needle and a held list of at least
/// `IN_SCALAR_SET_FROM` items, by a lookup in the list's sorted values
/// (ledger L-2308): any item equal is true, else a null in the list is null,
/// else false, as the scan answers. `None`: the caller scans.
pub fn in_scalar_set(items: &std::sync::Arc<Vec<Value>>, needle: &Value) -> Option<Value> {
    if items.len() < IN_SCALAR_SET_FROM
        || !matches!(needle, Value::Str(_) | Value::Int(_) | Value::Float(_) | Value::Bool(_))
    {
        return None;
    }
    SCALAR_SETS.with(|m| {
        let mut m = m.borrow_mut();
        let at = match m.iter().position(|s| std::ptr::eq(s.list.as_ptr(), std::sync::Arc::as_ptr(items))) {
            Some(at) => at,
            None => {
                let built = ScalarSet::of(items)?;
                if m.len() >= IN_SCALAR_SETS_HELD {
                    m.remove(0);
                }
                m.push(built);
                counted!("cypher.IN sorted a held list's scalars once for lookups");
                m.len() - 1
            }
        };
        let hit = m[at].holds(items, needle)?;
        counted!("cypher.IN looked a scalar up in its held list's sorted values");
        Some(if hit {
            Value::Bool(true)
        } else if m[at].null {
            sometimes!("cypher.null propagated through a predicate", true);
            Value::Null
        } else {
            Value::Bool(false)
        })
    })
}

// ─── Lists, held to the statement's row budget ──────────────────────────────

std::thread_local! {
    /// The most list values one evaluation of an expression may build, as the
    /// running statement installed it ([`ListAllowance`]); `None`, no bound.
    static LIST_LIMIT: std::cell::Cell<Option<usize>> = const { std::cell::Cell::new(None) };
    /// The evaluation running on this thread: how deeply `eval_with` is
    /// nested, and the list values built since its outermost call.
    static LIST_SPENT: std::cell::Cell<(u32, usize)> = const { std::cell::Cell::new((0, 0)) };
    /// Whether the list meter was told of the evaluation running on this
    /// thread, and how many values it is told at next ([`set_list_meter`]):
    /// [`LIST_METER_FROM`] more than it was last told (ledger L-2622).
    static LIST_TOLD: std::cell::Cell<(bool, usize)> = const { std::cell::Cell::new((false, LIST_METER_FROM)) };
    /// The bytes the evaluation running on this thread copied into the maps
    /// and lists it holds, and how many of them the copy meter was told
    /// ([`set_copy_meter`]).
    static COPIED: std::cell::Cell<(usize, usize)> = const { std::cell::Cell::new((0, 0)) };
    /// The advance of the built-in being built on this thread, told before
    /// its charge and stepped down by its builder as it fills ([`Building`]).
    static BUILDING: std::cell::RefCell<Option<Advance>> = const { std::cell::RefCell::new(None) };
}

/// What the list values an evaluation holds are told to as they grow: the
/// running statement's memory meter (ledger L-2056), which may refuse them.
/// Told at each doubling from 4,096 values, so a short list costs it
/// nothing, and 0 once the evaluation ends.
pub type ListMeter = fn(usize) -> Result<(), EvalError>;

/// The list meter, set once by the engine that meters its statements.
static LIST_METER: std::sync::OnceLock<ListMeter> = std::sync::OnceLock::new();

/// The values an evaluation holds before its list meter is first told:
/// about a hundred kilobytes, under which nothing is worth a meter's
/// atomics.
const LIST_METER_FROM: usize = 4_096;

/// Tell `meter` what every evaluation from now holds in lists as they grow
/// ([`ListMeter`]): the engine's statement meter, which counts them against
/// the statement and may refuse them. Set once for the process; a second
/// call keeps the first.
pub fn set_list_meter(meter: ListMeter) {
    let _ = LIST_METER.set(meter);
}

/// What the bytes an evaluation copies into the maps and lists it holds are
/// told to: the running statement's memory meter, which may refuse them, and
/// 0 once the evaluation ends (ledger L-2762). A count of bytes and of
/// nothing else: no copy counts towards an evaluation's list values or a
/// statement's rows.
pub type CopyMeter = fn(usize) -> Result<(), EvalError>;

/// The copy meter, set once by the engine that meters its statements.
static COPY_METER: std::sync::OnceLock<CopyMeter> = std::sync::OnceLock::new();

/// The bytes that pass between two tellings of the copy meter.
const COPY_METER_EVERY: usize = 256 * 1024;

/// Tell `meter` what every evaluation from now copies into maps and lists
/// ([`CopyMeter`]). Set once for the process; a second call keeps the first.
pub fn set_copy_meter(meter: CopyMeter) {
    let _ = COPY_METER.set(meter);
}

/// What the engine is told of the lists an evaluation builds beside the
/// values they hold (ledger L-2622), set once with the list meter
/// ([`set_list_growth`]).
#[derive(Clone, Copy)]
pub struct ListGrowth {
    /// A list grows from a capacity of the first many values to the second:
    /// its old buffer, copied and let go of, stands until the allocator gives
    /// it back, so it is held on the statement by size until then. Refused
    /// past the statement's share before the list grows.
    pub grew: fn(usize, usize) -> Result<(), EvalError>,
    /// What a builder was charged for before it made it and has not made
    /// yet moves by this many values, its own difference: the process's
    /// memory does not show them. Whether the engine counted it.
    pub advance: fn(isize) -> bool,
}

/// The engine's ear for lists' growth, set once with the list meter.
static LIST_GROWTH: std::sync::OnceLock<ListGrowth> = std::sync::OnceLock::new();

/// Tell `growth` of every list an evaluation grows, and of what a builder
/// was charged for in advance, from now ([`ListGrowth`]). Set once for the
/// process; a second call keeps the first.
pub fn set_list_growth(growth: ListGrowth) {
    let _ = LIST_GROWTH.set(growth);
}

/// The capacity from which a list's growth is told (ledger L-2622): a
/// shorter list grows as any vector does, too small for a meter's atomics.
const GROWTH_FROM: usize = LIST_METER_FROM;

/// A growing list's capacity at its first allocation: four values, as a
/// vector of values takes it (ledger L-2622). Grown to exactly what it needs,
/// a list's first four values took three allocations.
const FIRST_LIST_CAPACITY: usize = 4;

/// What a builder was charged for before it made it, told to the engine as
/// an advance until it is made (ledger L-2622, [`ListGrowth::advance`]): each
/// tell its own difference from the last, and what it told taken back as it
/// drops — made, refused or cancelled. Told BEFORE the charge it stands for:
/// a reading between the two finds that memory not shown yet.
struct Advance {
    /// The values it told that the engine counted.
    told: usize,
}

impl Advance {
    fn new() -> Advance {
        Advance { told: 0 }
    }

    /// Of what its builder was charged for, `n` values are not made yet.
    fn tell(&mut self, n: usize) {
        if n == self.told {
            return;
        }
        if let Some(growth) = LIST_GROWTH.get() {
            let signed = |v: usize| isize::try_from(v).unwrap_or(isize::MAX);
            if (growth.advance)(signed(n) - signed(self.told)) {
                self.told = n;
            }
        }
    }
}

impl Drop for Advance {
    fn drop(&mut self) {
        self.tell(0);
    }
}

/// The advance of a built-in charged before it is built (ledger L-2622):
/// told whole before its charge, stepped down by its builder as it fills
/// ([`building_left`]), and taken back as this guard drops, once the call
/// returns or fails. Under [`GROWTH_FROM`] values nothing is told.
struct Building {
    installed: bool,
    previous: Option<Advance>,
}

impl Building {
    fn tell(n: usize) -> Building {
        if n < GROWTH_FROM || LIST_GROWTH.get().is_none() {
            return Building { installed: false, previous: None };
        }
        let mut advance = Advance::new();
        advance.tell(n);
        Building { installed: true, previous: BUILDING.with(|b| b.replace(Some(advance))) }
    }
}

impl Drop for Building {
    fn drop(&mut self) {
        if self.installed {
            drop(BUILDING.with(|b| b.replace(self.previous.take())));
        }
    }
}

/// The built-in being built on this thread has `n` values still to make
/// ([`Building`]).
fn building_left(n: usize) {
    BUILDING.with(|b| {
        if let Some(advance) = b.borrow_mut().as_mut() {
            advance.tell(n);
        }
    });
}

/// What a list the allocator cannot give is answered with: the share's
/// refusal, never an abort.
fn no_room(values: usize) -> EvalError {
    let bytes = (values as u64).saturating_mul(std::mem::size_of::<Value>() as u64);
    EvalError::StatementMemory { held_mb: bytes.div_ceil(1024 * 1024) }
}

/// A list to be built of exactly `len` values, every one of them (ledger
/// L-2622): one buffer, reserved before the first value and never grown, so
/// nothing is copied and nothing let go of stands beside it. Only where every
/// value the source gives comes out: a bound is not a length.
fn list_with_exactly(len: usize) -> Result<Vec<Value>, EvalError> {
    let mut out = Vec::new();
    out.try_reserve_exact(len).map_err(|_| no_room(len))?;
    Ok(out)
}

/// Make room in `out`, a list the running evaluation builds, for `more`
/// values past what it holds, its growth charged before it is made (ledger
/// L-2622). A vector that grows copies its values into a buffer of twice its
/// capacity and lets the old one go, and the allocator gives that back only
/// some time later: so the old buffer is held on the statement by size until
/// then ([`ListGrowth::grew`]), and the copy told as an advance before that
/// charge, until it is made. Refused past the statement's share before it grows; a
/// capacity the allocator cannot give is the share's refusal too, and never
/// an abort. The values themselves are charged as the list holds them, as
/// they always were.
fn grow_list(out: &mut Vec<Value>, more: usize) -> Result<(), EvalError> {
    let need = out.len().saturating_add(more);
    let cap = out.capacity();
    if need <= cap {
        return Ok(());
    }
    let next = need.max(cap.saturating_mul(2)).max(FIRST_LIST_CAPACITY);
    // Told until the copy is made: this guard's drop, after the reservation.
    let mut copying = Advance::new();
    if next >= GROWTH_FROM
        && let Some(growth) = LIST_GROWTH.get()
    {
        copying.tell(cap);
        (growth.grew)(cap, next)?;
    }
    out.try_reserve_exact(next - out.len()).map_err(|_| no_room(next))
}

/// Tell the list meter, if one is set, that the running evaluation holds
/// `spent` values, at every [`LIST_METER_FROM`] values past what it was last
/// told (ledger L-2622): at most that many of an evaluation's values are
/// untold. Told only as they doubled, half of what an evaluation held could
/// be: 4.5 GiB at 2^26 values.
fn meter_lists(spent: usize) -> Result<(), EvalError> {
    let Some(meter) = LIST_METER.get() else {
        return Ok(());
    };
    let due = LIST_TOLD.with(|t| {
        let (_, next) = t.get();
        let due = spent >= next;
        if due {
            t.set((true, spent.saturating_add(LIST_METER_FROM)));
        }
        due
    });
    if due { meter(spent) } else { Ok(()) }
}

/// A statement's list allowance, installed on this thread for as long as the
/// guard lives; the one before it is put back when it drops.
///
/// Every list an expression builds — `range()`, a comprehension, a pattern
/// comprehension, a literal, a concatenation (so a `reduce` that grows its
/// accumulator), a list a function returns new — is charged to the
/// evaluation building it, and an evaluation past the allowance is refused
/// ([`EvalError::ListBudget`]); `range()` is charged before it builds
/// anything, once its arguments are ones it would build from. Charged per
/// evaluation, not per statement: a list one row builds and drops is not held
/// against the next, so a short list in a predicate costs a long scan
/// nothing, while lists built inside a list — `[i IN range(1, K) | range(1,
/// K)]` — are charged in full. The allowance is the configured budget, not
/// the statement's share of it, which divides by every tenant's statements in
/// flight and would be told by the refusal (M38). The engine installs it per
/// statement and carries it onto the statement's workers, so every evaluator
/// holds to it, with graph hooks or without (the review of rev 276).
pub struct ListAllowance(Option<usize>);

impl ListAllowance {
    /// Install `limit` — `None`, no bound — until the guard drops.
    #[must_use]
    pub fn install(limit: Option<usize>) -> ListAllowance {
        ListAllowance(LIST_LIMIT.with(|l| l.replace(limit)))
    }

    /// Install `limit` where it is stricter than the allowance in force, and
    /// keep that one otherwise: a statement run inside another never loosens
    /// the outer statement's bound.
    #[must_use]
    pub fn narrow(limit: Option<usize>) -> ListAllowance {
        let now = list_allowance();
        ListAllowance::install(match (now, limit) {
            (Some(a), Some(b)) => Some(a.min(b)),
            (a, b) => a.or(b),
        })
    }
}

impl Drop for ListAllowance {
    fn drop(&mut self) {
        LIST_LIMIT.with(|l| l.set(self.0));
    }
}

/// The list allowance installed on this thread, if any.
pub fn list_allowance() -> Option<usize> {
    LIST_LIMIT.with(std::cell::Cell::get)
}

/// One evaluation's account, opened by `eval_with`'s outermost call on a
/// thread: a nested call — a subquery's expressions — charges the evaluation
/// it is part of.
struct Evaluation;

impl Evaluation {
    fn enter() -> Evaluation {
        LIST_SPENT.with(|s| {
            let (depth, spent) = s.get();
            s.set((depth + 1, if depth == 0 { 0 } else { spent }));
            if depth == 0 {
                COPIED.with(|c| c.set((0, 0)));
            }
        });
        Evaluation
    }
}

impl Drop for Evaluation {
    fn drop(&mut self) {
        let outermost = LIST_SPENT.with(|s| {
            let (depth, spent) = s.get();
            s.set((depth.saturating_sub(1), spent));
            depth <= 1
        });
        // The evaluation ended, however it ended: what it told the list
        // meter it held goes.
        if outermost {
            let (told, _) = LIST_TOLD.with(|t| t.replace((false, LIST_METER_FROM)));
            if let (true, Some(meter)) = (told, LIST_METER.get()) {
                let _ = meter(0);
            }
            let copies_told = COPIED.with(|c| {
                let (bytes, told) = c.get();
                c.set((bytes, 0));
                told
            });
            if let (true, Some(meter)) = (copies_told > 0, COPY_METER.get()) {
                let _ = meter(0);
            }
        }
    }
}

/// Charge `n` list values, built by `what`, to the running evaluation: held
/// to the allowance, and told to the list meter.
fn charge_list(n: usize, what: impl FnOnce() -> String) -> Result<(), EvalError> {
    let limit = list_allowance();
    if limit.is_none() && LIST_METER.get().is_none() {
        return Ok(());
    }
    let spent = LIST_SPENT.with(|s| {
        let (depth, spent) = s.get();
        let spent = spent.saturating_add(n);
        s.set((depth, spent));
        spent
    });
    if limit.is_some_and(|limit| spent > limit) {
        counted!("cypher.lists refused past the row budget");
        return Err(EvalError::ListBudget { what: what() });
    }
    meter_lists(spent)
}

/// The values the running evaluation holds charged.
fn list_spent() -> usize {
    LIST_SPENT.with(|s| s.get().1)
}

/// Settle the running evaluation's account at `mark` plus `kept`: what was
/// built since `mark` and not kept is credited back, and what is kept stays
/// charged — refused if it passes the allowance. The bound is on what an
/// evaluation HOLDS, not on everything it built and dropped: summed, the
/// transient lists of a hub's per-match scoring passed the floor though only
/// one existed at a time (the review of #28).
fn settle_list(mark: usize, kept: usize, what: impl FnOnce() -> String) -> Result<(), EvalError> {
    let limit = list_allowance();
    if limit.is_none() && LIST_METER.get().is_none() {
        return Ok(());
    }
    let spent = mark.saturating_add(kept);
    LIST_SPENT.with(|s| {
        let (depth, _) = s.get();
        s.set((depth, spent));
    });
    if limit.is_some_and(|limit| spent > limit) {
        counted!("cypher.lists refused past the row budget");
        return Err(EvalError::ListBudget { what: what() });
    }
    meter_lists(spent)
}

/// Bytes of a string charged as one value: about what a value itself takes.
const STRING_BYTES_PER_VALUE: usize = 64;

/// What `v` holds that is its own: the values of every list in it nobody
/// else holds (a parameter's or a variable's list is shared, and costs this
/// evaluation nothing), and its strings, at one value per 64 bytes.
fn retained(v: &Value) -> usize {
    match v {
        Value::List(items) if std::sync::Arc::strong_count(items) == 1 => {
            items.iter().map(retained).fold(items.len(), usize::saturating_add)
        }
        Value::Map(m) => m.values().map(retained).fold(0, usize::saturating_add),
        Value::Str(s) => s.len() / STRING_BYTES_PER_VALUE,
        _ => 0,
    }
}

/// The bytes a copy of `v` takes on the heap: none for a list, which a copy
/// shares; a map's entries, a node's labels and an entity's properties at
/// every depth, which it does not; and its strings where `strings`, for a
/// string an operator or a call built is charged as it is built. With
/// `lists`, the entries of the lists nobody else holds too, which `v` has of
/// its own though a copy would share them; never a list's places, which are
/// charged as values.
fn copy_bytes(v: &Value, strings: bool, lists: bool) -> usize {
    let entries = |m: &BTreeMap<String, Value>| {
        m.iter().fold(0usize, |n, (k, v)| {
            n.saturating_add(std::mem::size_of::<(String, Value)>())
                .saturating_add(k.len())
                .saturating_add(copy_bytes(v, strings, lists))
        })
    };
    match v {
        Value::Map(m) => entries(m),
        Value::Node { labels, props, .. } => labels
            .iter()
            .fold(entries(props), |n, l| n.saturating_add(std::mem::size_of::<String>()).saturating_add(l.len())),
        Value::Rel { rel_type, props, .. } => entries(props).saturating_add(rel_type.len()),
        Value::Peer { value, .. } => std::mem::size_of::<Value>().saturating_add(copy_bytes(value, strings, lists)),
        Value::Str(s) if strings => s.len(),
        Value::List(items) if lists && std::sync::Arc::strong_count(items) == 1 => {
            items.iter().fold(0usize, |n, v| n.saturating_add(copy_bytes(v, strings, lists)))
        }
        _ => 0,
    }
}

/// The bytes the running evaluation holds charged as copies.
fn copies() -> usize {
    COPIED.with(|c| c.get().0)
}

/// The running evaluation's copies are `bytes` in all, told to the copy meter
/// once they are [`COPY_METER_EVERY`] from what it was last told, either way.
fn hold_copies(bytes: usize) -> Result<(), EvalError> {
    let Some(meter) = COPY_METER.get() else {
        return Ok(());
    };
    let due = COPIED.with(|c| {
        let (_, told) = c.get();
        let due = bytes.abs_diff(told) >= COPY_METER_EVERY;
        c.set((bytes, if due { bytes } else { told }));
        due
    });
    if due { meter(bytes) } else { Ok(()) }
}

/// Charge the copy of `v` about to be made, or handed over.
fn charge_copy(v: &Value, strings: bool) -> Result<(), EvalError> {
    if COPY_METER.get().is_none() {
        return Ok(());
    }
    match copy_bytes(v, strings, false) {
        0 => Ok(()),
        n => hold_copies(copies().saturating_add(n)),
    }
}

/// Charge the copies of `items` about to be made into a list, beside the
/// places they take in it.
fn charge_copies(items: &[Value]) -> Result<(), EvalError> {
    if COPY_METER.get().is_none() {
        return Ok(());
    }
    match items.iter().fold(0usize, |n, v| n.saturating_add(copy_bytes(v, true, false))) {
        0 => Ok(()),
        n => hold_copies(copies().saturating_add(n)),
    }
}

/// Of what was copied since `mark`, `v` is what is kept: the rest is given
/// back.
fn keep_copies(mark: usize, v: &Value) -> Result<(), EvalError> {
    let since = copies().saturating_sub(mark);
    if since == 0 {
        return Ok(());
    }
    hold_copies(mark.saturating_add(since.min(copy_bytes(v, true, true))))
}

/// The account of a list gathered from the rows of a query run inside the
/// evaluation of an expression: each value charged to the running evaluation
/// as it is taken from its row, by what it holds — a node by its properties
/// too — and charged until the evaluation ends, whose caller holds the list
/// from there ([`take_evaluation_made`]).
///
/// The query ran its own expressions inside this evaluation, which charged
/// what they built and never gave it back: each settling here puts the account
/// at what it was before the query, and what was gathered.
pub struct Gathered {
    /// What gathers it, for a refusal.
    what: &'static str,
    spent: usize,
    copied: usize,
    values: usize,
    bytes: usize,
}

impl Gathered {
    /// Nothing gathered yet by `what`. Made before its query or walk runs.
    #[must_use]
    pub fn by(what: &'static str) -> Gathered {
        Gathered { what, spent: list_spent(), copied: copies(), values: 0, bytes: 0 }
    }

    /// `v` is one more value of the list: refused past the row budget or the
    /// statement's share of memory.
    pub fn keep(&mut self, v: &Value) -> Result<(), EvalError> {
        self.values = self.values.saturating_add(1).saturating_add(places(v));
        self.bytes = self.bytes.saturating_add(copy_bytes(v, true, true));
        self.settle()
    }

    /// The account at what is gathered and no more: after a run that gave no
    /// row as well.
    pub fn settle(&self) -> Result<(), EvalError> {
        settle_list(self.spent, self.values, || self.what.to_string())?;
        hold_copies(self.copied.saturating_add(self.bytes))
    }
}

/// The places of every list `v` holds that nobody else holds.
fn places(v: &Value) -> usize {
    fn all<'v>(items: impl Iterator<Item = &'v Value>) -> usize {
        items.map(places).fold(0, usize::saturating_add)
    }
    match v {
        Value::List(items) if std::sync::Arc::strong_count(items) == 1 => {
            items.len().saturating_add(all(items.iter()))
        }
        Value::Map(m) => all(m.values()),
        Value::Node { props, .. } | Value::Rel { props, .. } => all(props.values()),
        _ => 0,
    }
}

/// `e`, a part of a list, a map or a map projection, evaluated, and what
/// putting it there copies charged in bytes to the statement's memory meter:
/// a variable's or a parameter's value before the copy is made, any other's
/// as it is handed over.
fn part(e: &Expr, scope: &Scope<'_>, hooks: Option<&dyn GraphHooks>) -> Result<Value, EvalError> {
    let held = match e {
        Expr::Var(v) => scope.var(v),
        Expr::Param(p) => scope.params.get(p),
        // Each part of its own charged as it is made, or nothing to copy.
        Expr::Map(_)
        | Expr::List(_)
        | Expr::MapProjection { .. }
        | Expr::Null
        | Expr::Bool(_)
        | Expr::Int(_)
        | Expr::Float(_)
        | Expr::Str(_) => return eval_inner(e, scope, hooks),
        _ => None,
    };
    if let Some(held) = held {
        charge_copy(held, true)?;
        return eval_inner(e, scope, hooks);
    }
    let v = eval_inner(e, scope, hooks)?;
    charge_copy(&v, matches!(e, Expr::Prop(..) | Expr::Index(..) | Expr::Case { .. }))?;
    Ok(v)
}

/// A list literal. Of its own, not an arm of [`eval_inner`]: the evaluator's
/// frame, a level's worth of stack, holds none of what it needs.
#[inline(never)]
fn list_literal(items: &[Expr], scope: &Scope<'_>, hooks: Option<&dyn GraphHooks>) -> Result<Value, EvalError> {
    charge_list(items.len(), || "a list literal".to_string())?;
    shallow(
        Value::List(
            items
                .iter()
                .map(|e| part(e, scope, hooks))
                .collect::<Result<Vec<_>, _>>()?
                .into(),
        ),
        "a list literal",
    )
}

/// A map literal. Of its own, not an arm of [`eval_inner`]: the evaluator's
/// frame, a level's worth of stack, holds none of what it needs.
#[inline(never)]
fn map_literal(entries: &[(String, Expr)], scope: &Scope<'_>, hooks: Option<&dyn GraphHooks>) -> Result<Value, EvalError> {
    let mut m = BTreeMap::new();
    for (k, e) in entries {
        charge_entry(k)?;
        m.insert(k.clone(), part(e, scope, hooks)?);
    }
    shallow(Value::Map(m), "a map literal")
}

/// A map projection. Of its own, not an arm of [`eval_inner`]: the evaluator's
/// frame, a level's worth of stack, holds none of what it needs.
#[inline(never)]
fn map_projection(of: &Expr, items: &[crate::ast::MapProjectionItem], scope: &Scope<'_>, hooks: Option<&dyn GraphHooks>) -> Result<Value, EvalError> {
    use crate::ast::MapProjectionItem as Item;
    let base = eval_inner(of, scope, hooks)?;
    let props: BTreeMap<String, Value> = match &base {
        Value::Null => return Ok(Value::Null),
        Value::Node { props, .. } | Value::Rel { props, .. } => props.clone(),
        Value::Map(m) => m.clone(),
        other if crate::made_up::props(other).is_some() => crate::made_up::props(other).cloned().unwrap_or_default(),
        other => {
            return Err(EvalError::Type {
                what: "a map projection".to_string(),
                got: other.type_name().to_string(),
            });
        }
    };
    let mut out = BTreeMap::new();
    for item in items {
        match item {
            Item::AllProperties => {
                for (k, v) in &props {
                    charge_entry(k)?;
                    charge_copy(v, true)?;
                    out.insert(k.clone(), v.clone());
                }
            }
            Item::Property(k) => {
                charge_entry(k)?;
                charge_copy(props.get(k).unwrap_or(&Value::Null), true)?;
                out.insert(k.clone(), props.get(k).cloned().unwrap_or(Value::Null));
            }
            Item::Entry(k, e) => {
                charge_entry(k)?;
                out.insert(k.clone(), part(e, scope, hooks)?);
            }
            Item::Variable(v) => {
                let val = scope.var(v).ok_or_else(|| EvalError::UnknownVar(v.clone()))?;
                charge_entry(v)?;
                charge_copy(val, true)?;
                out.insert(v.clone(), val.clone());
            }
        }
    }
    shallow(Value::Map(out), "a map projection")
}

/// Charge an entry of a map named `k`: its place, and its name.
fn charge_entry(k: &str) -> Result<(), EvalError> {
    if COPY_METER.get().is_none() {
        return Ok(());
    }
    hold_copies(copies().saturating_add(std::mem::size_of::<(String, Value)>()).saturating_add(k.len()))
}

/// The bytes the last evaluation on this thread made and its value still held
/// as it ended, its lists' places and what it copied, taken: 0 the next time,
/// until another is made. A caller that keeps the value holds that many from
/// there on. 0 inside an evaluation too, which stays charged for what a part
/// of it made until it ends itself.
pub fn take_evaluation_made() -> usize {
    LIST_SPENT.with(|s| match s.get() {
        (0, spent) => {
            s.set((0, 0));
            let (copied, _) = COPIED.with(|c| c.replace((0, 0)));
            spent.saturating_mul(std::mem::size_of::<Value>()).saturating_add(copied)
        }
        _ => 0,
    })
}

/// Charge a string of `bytes` about to be built.
fn charge_str(bytes: usize, what: impl FnOnce() -> String) -> Result<(), EvalError> {
    charge_list(bytes / STRING_BYTES_PER_VALUE, what)
}

/// The values a list built new holds — none for one shared with something
/// else (a parameter, a variable, a list passed through): what a function
/// returns is charged only when it built it.
fn built_new(v: &Value) -> usize {
    match v {
        Value::List(items) if std::sync::Arc::strong_count(items) == 1 => items.len(),
        _ => 0,
    }
}

/// The values a concatenation adding `added` to `list` builds: those it adds
/// to a list nobody else holds, which grows in place, or the whole result
/// when `list` is shared and is copied.
fn grown(list: &std::sync::Arc<Vec<Value>>, added: usize) -> usize {
    if std::sync::Arc::strong_count(list) == 1 && std::sync::Arc::weak_count(list) == 0 {
        added
    } else {
        list.len().saturating_add(added)
    }
}

// ─── Values, held to a nesting depth ────────────────────────────────────────

/// The deepest a value may nest: a list in a list in a map in a list….
///
/// # Why a value needs a depth at all
///
/// A value is a tree, and everything that handles one recurses per level —
/// equality, ordering, the wire encoder, and DROP, which is not a function
/// anyone can rewrite: it is the compiler's, a frame per level, and a value
/// deep enough overflows the stack when it goes out of scope. The parser
/// bounds what a statement can nest in its TEXT. It cannot bound what a
/// statement builds as it RUNS:
///
/// ```text
/// RETURN reduce(a = [], x IN range(1, 40000) | [a])
/// ```
///
/// is fifty bytes, parses at depth three, and builds a list nested 40,000
/// deep — one more level per step. Measured on the declared 4 MiB stack: it
/// killed an unoptimised build at 7,227 levels and an OPTIMISED one at 37,353,
/// before the value ever reached the encoder; nested maps (`{k: a}`) at 1,661
/// and 7,050; comparing such a value to itself at 2,442 and 12,452. A stack
/// overflow is not a panic — it is the process.
///
/// # Where it is held
///
/// Where a level is ADDED: a list or map literal, a map projection, a
/// comprehension's result, a function's result when an argument was itself
/// nested or when the function builds its value from TEXT (the JSON
/// functions, whose reader stops at the limit and never builds past it — a
/// string of brackets is a scalar argument that spells any depth it likes),
/// and `+` appending a map to a list. Checked there, a value past the
/// limit exists for exactly as long as it takes to refuse it — it is at most
/// one level over, and drops safely. Everything else an expression does
/// (indexing, slicing, concatenating two lists) only rearranges levels that
/// were already admitted.
///
/// What is NOT checked is `collect()`, which lives in the interpreter and
/// adds one level per aggregating clause — bounded by the number of clauses a
/// statement may have (`stack::MAX_STATEMENT_STACK_BYTES`), a few hundred at
/// the very most, which the figures above clear several times over.
///
/// # Why 128
///
/// Twice the parser's nesting limit: a literal nested as deep as the parser
/// will read, wrapped once more in another, still evaluates — so nothing the
/// PARSER accepts is refused HERE on its text alone (the openCypher TCK's
/// deepest literal is 40). And a quarter of a megabyte at the dearest
/// measured cost (2.5 KiB a level, dropping nested maps unoptimised), which
/// fits in the megabyte the statement's stack budget leaves spare.
pub const MAX_VALUE_DEPTH: usize = 128;

/// How deep `v` nests, if no deeper than `allowed`; `None` past it.
///
/// A list shared by several holders is measured ONCE (`seen`), by its
/// address — every list reached here is borrowed for the whole walk, so an
/// address names one list. Without that, a value that shares its parts —
/// `reduce(a = [1], x IN range(1, 60) | [a, a])`, sixty lists in memory and
/// 2^60 paths through them — is walked a path at a time and never finishes.
fn nesting(v: &Value, allowed: usize, seen: &mut BTreeMap<usize, usize>) -> Option<usize> {
    let within = |items: &mut dyn Iterator<Item = &Value>, seen: &mut BTreeMap<usize, usize>| {
        let inner = allowed.checked_sub(1)?;
        let mut deepest = 0;
        for item in items {
            deepest = deepest.max(nesting(item, inner, seen)?);
        }
        Some(deepest + 1)
    };
    match v {
        Value::List(items) | Value::Path(items) => {
            let shared = std::sync::Arc::strong_count(items) > 1;
            let address = std::sync::Arc::as_ptr(items) as usize;
            if shared {
                if let Some(&depth) = seen.get(&address) {
                    return (depth <= allowed).then_some(depth);
                }
            }
            let depth = within(&mut items.iter(), seen)?;
            if shared {
                seen.insert(address, depth);
            }
            Some(depth)
        }
        Value::Map(m) => within(&mut m.values(), seen),
        Value::Node { props, .. } | Value::Rel { props, .. } => within(&mut props.values(), seen),
        Value::Peer { value, .. } => within(&mut std::iter::once(value.as_ref()), seen),
        _ => Some(0),
    }
}

/// `v`, or a refusal when `what` built it nested past [`MAX_VALUE_DEPTH`].
fn shallow(v: Value, what: &str) -> Result<Value, EvalError> {
    if nesting(&v, MAX_VALUE_DEPTH, &mut BTreeMap::new()).is_none() {
        counted!("cypher.values refused past the nesting limit");
        return Err(EvalError::Nesting { what: what.to_string() });
    }
    Ok(v)
}

/// Whether `v` holds other values — what makes wrapping it one level deeper
/// worth measuring.
fn nests(v: &Value) -> bool {
    matches!(
        v,
        Value::List(_)
            | Value::Path(_)
            | Value::Map(_)
            | Value::Node { .. }
            | Value::Rel { .. }
            | Value::Peer { .. }
    )
}

/// Evaluate an expression in a scope.
pub fn eval(expr: &Expr, scope: &Scope<'_>) -> Result<Value, EvalError> {
    eval_with(expr, scope, None)
}

/// The graph hooks: an interpreter supplies these so `EXISTS {}`,
/// `COUNT {}` and pattern comprehensions evaluate against a graph. Without
/// them those forms refuse BY NAME.
pub trait GraphHooks {
    /// Evaluate `EXISTS { body }` under `scope`.
    fn exists(
        &self,
        body: &crate::stmt::SubqueryBody,
        scope: &Scope<'_>,
    ) -> Result<Value, EvalError>;
    /// Evaluate `COLLECT { … }`, or a `COUNT { … }` over a `UNION`, under
    /// `scope`. A list is charged to the running evaluation as it is gathered,
    /// by the implementor ([`Gathered`]).
    fn rows(
        &self,
        body: &crate::stmt::RowsBody,
        scope: &Scope<'_>,
    ) -> Result<Value, EvalError>;
    /// Evaluate `COUNT { body }` under `scope`.
    fn count(
        &self,
        body: &crate::stmt::SubqueryBody,
        scope: &Scope<'_>,
    ) -> Result<Value, EvalError>;
    /// Evaluate a pattern comprehension under `scope`.
    fn pattern_comp(
        &self,
        path: &crate::stmt::PathPattern,
        filter: Option<&Expr>,
        map: &Expr,
        scope: &Scope<'_>,
    ) -> Result<Value, EvalError>;
    /// The node with the given id (backs `startNode`/`endNode`, which must yield
    /// the whole node so a chained `.prop` works, not a bare id).
    fn node_by_id(&self, id: u64) -> Result<Value, EvalError>;
    /// The node `db.schema.visualization()` made up under the id `id`
    /// ([`crate::made_up`]): what `startNode` and `endNode` of a relationship
    /// it made up answer. Without a graph there is none, so the default refuses.
    fn made_up_node(&self, _id: u64) -> Result<Value, EvalError> {
        Err(EvalError::GraphDependent("an end of a relationship db.schema.visualization() made up"))
    }
    /// Whether entity `id` (a node when `is_rel` is false, else a relationship)
    /// was DELETEd earlier in the running statement — a subsequent property/label
    /// read on it must raise [`EvalError::DeletedEntity`]. Node and relationship
    /// id spaces are independent, hence `is_rel`. Defaults to `false` (no
    /// deletion tracking).
    fn is_deleted(&self, _id: u64, _is_rel: bool) -> bool {
        false
    }
    /// Embed `texts` with the embedding `provider` under `config` — backs
    /// `ai.text.embed`: one VECTOR per text, in order. An evaluator without a
    /// graph has no provider, so the default refuses.
    fn embed(
        &self,
        _texts: &[String],
        _provider: &str,
        _config: &BTreeMap<String, Value>,
    ) -> Result<Vec<Value>, EvalError> {
        Err(EvalError::GraphDependent("ai.text.embed"))
    }
    /// Whether the vectors `a` and `b` may be compared by the function `name`:
    /// refused where the graph knows that two models made them. Without a graph
    /// nothing is known of either.
    fn may_compare(
        &self,
        _name: &str,
        _a: &std::sync::Arc<crate::VectorValue>,
        _b: &std::sync::Arc<crate::VectorValue>,
    ) -> Result<(), EvalError> {
        Ok(())
    }
    /// The element id of node `id` where its graph gave it an imported
    /// identity (ledger L-2348), which `elementId()` answers in place of
    /// `n:<id>`. Defaults to `None`: no graph, no imported identities.
    fn node_element_id(&self, _id: u64) -> Result<Option<String>, EvalError> {
        Ok(None)
    }
    /// The element id of relationship `id` where its graph writes another
    /// than `r:<id>`: one whose ids name the graph. Defaults to `None`.
    fn rel_element_id(&self, _id: u64) -> Option<String> {
        None
    }
    /// Evaluate `EXISTS { body }` under `scope` where it is operand `at` of
    /// the AND chain [`eval_where_with`] evaluates (counted from 0, left to
    /// right, as [`Expr::conjuncts`] lists the chain), alone or under one
    /// `NOT`. An interpreter that planned something for the operand at that
    /// place answers by it. Defaults to [`GraphHooks::exists`].
    fn exists_in_where(
        &self,
        body: &crate::stmt::SubqueryBody,
        at: usize,
        scope: &Scope<'_>,
    ) -> Result<Value, EvalError> {
        let _ = at;
        self.exists(body, scope)
    }
}

/// Evaluate with optional graph hooks.
pub fn eval_with(
    expr: &Expr,
    scope: &Scope<'_>,
    hooks: Option<&dyn GraphHooks>,
) -> Result<Value, EvalError> {
    evaluate(expr, scope, hooks, false)
}

/// [`eval_with`] for a clause's WHERE: the same value, the same errors and
/// the same operands evaluated, and an `EXISTS` that is an operand of the
/// expression's AND chain, or the `NOT` of one, is asked of the hooks with
/// its place in the chain ([`GraphHooks::exists_in_where`]). The place is
/// the operand's index among [`Expr::conjuncts`], counted as the chain is
/// walked, an operand a decided chain skips included, so a body is named by
/// where it stands in the expression, whatever copy of it is evaluated.
pub fn eval_where_with(
    expr: &Expr,
    scope: &Scope<'_>,
    hooks: Option<&dyn GraphHooks>,
) -> Result<Value, EvalError> {
    evaluate(expr, scope, hooks, true)
}

/// One evaluation: [`eval_with`], or [`eval_where_with`] where `where_`.
fn evaluate(
    expr: &Expr,
    scope: &Scope<'_>,
    hooks: Option<&dyn GraphHooks>,
    where_: bool,
) -> Result<Value, EvalError> {
    counted!("cypher.expressions evaluated");
    let _evaluation = Evaluation::enter();
    let mark = list_spent();
    let copied = copies();
    let v = if where_ {
        eval_where_inner(expr, scope, hooks)?
    } else {
        eval_inner(expr, scope, hooks)?
    };
    // What the evaluation built and dropped is credited back; what its value
    // holds stays charged to the evaluation it is part of.
    if list_spent() > mark {
        settle_list(mark, retained(&v), || "an expression".to_string())?;
    }
    keep_copies(copied, &v)?;
    Ok(v)
}

/// The root of a WHERE ([`eval_where_with`]): an AND chain is decided as
/// [`eval_inner`] decides it, with each operand's place counted as the
/// chain is walked; any other expression is the chain's one operand, at 0.
fn eval_where_inner(
    expr: &Expr,
    scope: &Scope<'_>,
    hooks: Option<&dyn GraphHooks>,
) -> Result<Value, EvalError> {
    match expr {
        Expr::And(l, r) => {
            refuse_a_literal_that_is_no_boolean(&[&**l, &**r], "AND")?;
            let places = std::cell::Cell::new(0);
            connective(l, r, true, scope, hooks, Some(&places)).map(Truth::to_value)
        }
        _ => spine_operand(expr, 0, scope, hooks),
    }
}

/// Operand `at` of the AND chain [`eval_where_with`] evaluates: an `EXISTS`
/// there, or the `NOT` of one, is asked of the hooks with its place, and
/// evaluates as [`eval_inner`] evaluates it; any other operand is
/// [`eval_inner`]'s.
fn spine_operand(
    e: &Expr,
    at: usize,
    scope: &Scope<'_>,
    hooks: Option<&dyn GraphHooks>,
) -> Result<Value, EvalError> {
    let Some(h) = hooks else {
        return eval_inner(e, scope, hooks);
    };
    match e {
        Expr::ExistsSub(body) => h.exists_in_where(body, at, scope),
        Expr::Not(x) => match x.as_ref() {
            Expr::ExistsSub(body) => Ok((!truth_of(&h.exists_in_where(body, at, scope)?, "NOT")?).to_value()),
            _ => eval_inner(e, scope, hooks),
        },
        _ => eval_inner(e, scope, hooks),
    }
}

fn eval_inner(
    expr: &Expr,
    scope: &Scope<'_>,
    hooks: Option<&dyn GraphHooks>,
) -> Result<Value, EvalError> {
    match expr {
        Expr::Null => Ok(Value::Null),
        Expr::Bool(b) => Ok(Value::Bool(*b)),
        Expr::Int(i) => Ok(Value::Int(*i)),
        Expr::Float(f) => Ok(Value::Float(*f)),
        Expr::Str(s) => Ok(Value::Str(s.clone())),
        Expr::Param(p) => scope
            .params
            .get(p)
            .cloned()
            .ok_or_else(|| EvalError::UnknownParam(p.clone())),
        Expr::Var(v) => scope
            .var(v)
            .cloned()
            .ok_or_else(|| EvalError::UnknownVar(v.clone())),
        Expr::List(items) => list_literal(items, scope, hooks),
        Expr::Map(entries) => map_literal(entries, scope, hooks),
        Expr::Prop(of, key) => {
            // A property of a variable or a parameter is read WHERE THE VALUE
            // LIES. Evaluating `of` returned it owned, so `n.id` cloned the
            // whole node — its labels, its property map, every key string —
            // to read one entry: SNB BI bi4 orders 1,228,730 groups by
            // `forum.id` and `country.id`, and each key cost a node clone.
            let held = match of.as_ref() {
                Expr::Var(v) => scope.var(v),
                Expr::Param(p) => scope.params.get(p),
                _ => None,
            };
            match held {
                Some(v) => prop_of(v, key, hooks),
                None => prop_of(&eval_inner(of, scope, hooks)?, key, hooks),
            }
        }
        Expr::Index(of, idx) => {
            let of = eval_inner(of, scope, hooks)?;
            let idx = eval_inner(idx, scope, hooks)?;
            match (&of, &idx) {
                (Value::Null, _) | (_, Value::Null) => Ok(Value::Null),
                (Value::List(items), Value::Int(i)) => {
                    let n = items.len() as i64;
                    let i = if *i < 0 { *i + n } else { *i };
                    if (0..n).contains(&i) {
                        Ok(items[i as usize].clone())
                    } else {
                        Ok(Value::Null)
                    }
                }
                (Value::Map(m), Value::Str(k)) => Ok(m.get(k).cloned().unwrap_or(Value::Null)),
                // Dynamic property access: `n['prop']` on a node/relationship.
                (Value::Node { props, .. } | Value::Rel { props, .. }, Value::Str(k)) => {
                    Ok(props.get(k).cloned().unwrap_or(Value::Null))
                }
                (Value::Peer { .. }, Value::Str(k)) if crate::made_up::props(&of).is_some() => {
                    Ok(crate::made_up::props(&of).and_then(|props| props.get(k)).cloned().unwrap_or(Value::Null))
                }
                _ => Err(EvalError::Type {
                    what: "indexing".to_string(),
                    got: format!("{}[{}]", of.type_name(), idx.type_name()),
                }),
            }
        }
        Expr::Slice { of, from, to } => {
            // A Float written as a bound is refused before anything is evaluated, as Neo4j refuses it before the
            // statement runs (ledger L-2365); one whose type no literal says is truncated (`slice`).
            if from.iter().chain(to.iter()).any(|b| is_a_float_literal(b)) {
                return Err(EvalError::Type {
                    what: "slice bound".to_string(),
                    got: "float".to_string(),
                });
            }
            let of = eval_inner(of, scope, hooks)?;
            let from = from
                .as_ref()
                .map(|e| eval_inner(e, scope, hooks))
                .transpose()?;
            let to = to
                .as_ref()
                .map(|e| eval_inner(e, scope, hooks))
                .transpose()?;
            slice(of, from, to)
        }
        Expr::Bin(op, l, r) => bin(
            *op,
            eval_inner(l, scope, hooks)?,
            eval_inner(r, scope, hooks)?,
        ),
        // Fix 53: a GRAPH-DEPENDENT right operand (a subquery, a pattern
        // predicate, a pattern comprehension) is evaluated only when the
        // left side has not already decided the connective — `false AND
        // EXISTS {…}` is false and `true OR EXISTS {…}` is true without
        // running the body, the SelectOrSemiApply Neo4j plans for the same
        // shape. Only such an operand is skipped, and one that calls
        // `ai.text.embed`, which sends a text away: a scalar one still
        // evaluates, and what its error then does is `connective`'s. The
        // planner orders the cheap operands first (`subqueries_last`), so
        // the body is on the right whenever it can be. The viewer-visibility
        // listings (`scope-test OR owner-test OR EXISTS {…} OR EXISTS {…}`)
        // ran both membership bodies for every row the first disjunct had
        // already admitted.
        Expr::And(l, r) => {
            refuse_a_literal_that_is_no_boolean(&[&**l, &**r], "AND")?;
            connective(l, r, true, scope, hooks, None).map(Truth::to_value)
        }
        Expr::Or(l, r) => {
            refuse_a_literal_that_is_no_boolean(&[&**l, &**r], "OR")?;
            connective(l, r, false, scope, hooks, None).map(Truth::to_value)
        }
        Expr::Xor(l, r) => Ok(truth_of(&eval_inner(l, scope, hooks)?, "XOR")?
            .xor(truth_of(&eval_inner(r, scope, hooks)?, "XOR")?)
            .to_value()),
        Expr::Not(e) => Ok((!truth_of(&eval_inner(e, scope, hooks)?, "NOT")?).to_value()),
        Expr::Neg(e) => match eval_inner(e, scope, hooks)? {
            Value::Null => Ok(Value::Null),
            Value::Int(i) => i
                .checked_neg()
                .map(Value::Int)
                .ok_or(EvalError::Overflow("negation")),
            Value::Float(f) => Ok(Value::Float(-f)),
            Value::Duration {
                months,
                days,
                seconds,
                nanos,
            } => Ok(Value::Duration {
                months: -months,
                days: -days,
                seconds: -seconds,
                nanos: -nanos,
            }),
            other => Err(EvalError::Type {
                what: "unary minus".to_string(),
                got: other.type_name().to_string(),
            }),
        },
        Expr::IsNull { of, negated } => {
            // The one operator that looks AT null instead of through it.
            let is_null = matches!(eval_inner(of, scope, hooks)?, Value::Null);
            Ok(Value::Bool(is_null != *negated))
        }
        Expr::In(l, r) => {
            // A literal that is no list, refused before anything is evaluated
            // (ledger L-2644): `RETURN 1 IN true` is refused before it runs.
            if let Some(e) = refuse_a_literal_that_is_no_list(r) {
                return Err(e);
            }
            // Fix 110: a list held by a parameter or a bound variable is
            // tested IN PLACE — `eval_inner` hands every value owned, which
            // cloned the whole list per evaluation: the production NOT-IN
            // story pick cloned its 3,000-id `$existingIds` for each of its
            // 253 candidates, 73 ms of an 85 ms statement. An unknown name
            // still evaluates through `eval_inner` and raises as before.
            // `held`: the list is the same value for every row, so what is
            // built from it once serves them all (ledger L-2308).
            let owned: Value;
            let (list, held): (&Value, bool) = match r.as_ref() {
                Expr::Param(p) if scope.params.contains_key(p) => {
                    counted!("cypher.IN tested a held list in place");
                    (&scope.params[p], true)
                }
                Expr::Var(v) if scope.var(v).is_some() => {
                    counted!("cypher.IN tested a held list in place");
                    (scope.var(v).expect("checked"), true)
                }
                _ => {
                    owned = eval_inner(r, scope, hooks)?;
                    (&owned, false)
                }
            };
            // THE LIST FIRST (ledger L-2644): a null list is unknown and an
            // empty one false whatever the left side is, so neither asks it,
            // as the reference implementation's IN decides (its list
            // evaluated first, the left side only where the list has a
            // member). The left side was evaluated first, and
            // `size(v) IN []` over a number raised where it is false. An
            // error the left side raises against a list with a member is
            // still raised. A left side that cannot raise is evaluated once a
            // row, as before; against an empty or a null list, not at all.
            let alone = match list {
                Value::Null => Some(Value::Null),
                Value::List(items) if items.is_empty() => Some(Value::Bool(false)),
                _ => None,
            };
            if let Some(answer) = alone {
                counted!("cypher.IN answered by its list alone: null or empty");
                return Ok(answer);
            }
            let needle = eval_inner(l, scope, hooks)?;
            match list {
                // Decided above: a null or an empty list does not reach here.
                Value::Null => Ok(Value::Null),
                Value::List(items) => {
                    // A NODE NEEDLE AGAINST AN ALL-NODE LIST IS A SET LOOKUP.
                    //
                    // `IN` is a linear scan, and SNB BI bi4 pays it per row:
                    // `WHERE topForum2 IN topForums` over a 100-node list,
                    // measured at SF3 as AT LEAST 61 s of that query (b4e 239 s
                    // to b4f over 300 s). The comprehension form of this was
                    // already hoisted; this is the same cost in a `WHERE`,
                    // where that hoist does not reach.
                    //
                    // Narrow for the same reason as the comprehension hoist:
                    // NODES COMPARE BY IDENTITY, so a set of ids is exactly
                    // equivalent. `eq3` over anything else is not — Int and
                    // Float coerce, DateTimes compare by instant, Times
                    // normalise their offset, Lists recurse — so a needle that
                    // is not a node, or a list holding anything that is not a
                    // node, takes the scan unchanged. Nothing here can answer
                    // Unknown: a node equals a node or it does not.
                    //
                    // The memo is keyed on the list's OWN BUFFER, which only
                    // became possible when `Value::List` started sharing one:
                    // every row sees the same `Arc`, so one row builds the set
                    // and the rest hit it. It holds the `Arc` rather than a raw
                    // pointer, so a freed buffer cannot be reused at the same
                    // address and answer for a different list.
                    if let Value::Node { id: needle_id, .. } = needle {
                        if let Some(hit) = in_node_set(items, needle_id) {
                            return Ok(Value::Bool(hit));
                        }
                    }
                    // A SCALAR NEEDLE AGAINST A LONG HELD LIST IS A LOOKUP
                    // (ledger L-2308): a writing statement that walked
                    // 200,000 members for a list of 5,000 ids compared a
                    // thousand million pairs, 12.5 s in a debug build.
                    if held {
                        if let Some(answer) = in_scalar_set(items, &needle) {
                            return Ok(answer);
                        }
                    }
                    // openCypher: any True wins; else any Unknown → null;
                    // else false. A null needle against a nonempty list is
                    // Unknown per element, so null — and against [] is false.
                    let mut saw_unknown = false;
                    for item in items.iter() {
                        match needle.eq3(item) {
                            Truth::True => return Ok(Value::Bool(true)),
                            Truth::Unknown => saw_unknown = true,
                            Truth::False => {}
                        }
                    }
                    if saw_unknown {
                        sometimes!("cypher.null propagated through a predicate", true);
                        Ok(Value::Null)
                    } else {
                        Ok(Value::Bool(false))
                    }
                }
                // A RIGHT SIDE THAT IS NO LIST IS A LIST OF THAT ONE VALUE
                // (ledger L-2644), as the reference implementation takes it
                // when the statement runs: `5 IN $x` with `$x` 5 is true, with
                // 6 false, `'x' IN 'xyz'` false (a string is one value, not
                // its characters), and a map or an entity one value too. It
                // was refused, `right side is integer`. A literal the type
                // check can see is still refused before the statement runs.
                one => {
                    counted!("cypher.IN took a right side that is no list as a list of that one value");
                    Ok(needle.eq3(one).to_value())
                }
            }
        }
        Expr::Call {
            name,
            distinct: _,
            args,
            star,
        } => {
            // A long arithmetic chain, which the parser writes as a call (see
            // `fold_chain`): it is evaluated as the chain it stands for, not
            // as a function of its arguments.
            if let Some(fold) = expr.as_fold() {
                return fold_chain(fold, scope, hooks);
            }
            // A Float written where the built-in wants an integer is refused before anything is evaluated, as
            // Neo4j refuses it before the statement runs (ledger L-2365).
            if let Some(e) = refuse_a_float_literal_where_an_integer_is_wanted(name, args) {
                return Err(e);
            }
            if AGGREGATES.contains(&name.as_str()) || *star {
                return Err(EvalError::AggregateInScalarContext(name.clone()));
            }
            // COALESCE STOPS AT ITS FIRST ARGUMENT THAT IS NOT NULL (ledger
            // L-2642): its arguments are evaluated left to right, and none
            // after that one, so what a later argument would raise is never
            // met, as the reference implementation evaluates them. Every
            // argument was evaluated before the first non-null was picked,
            // and `coalesce(size(toStringOrNull(v)), size(v))` over a number
            // or a boolean raised "size(): takes a string or list" from the
            // argument it did not need. An error met before a non-null
            // argument is still raised, and all null is null. An aggregate
            // among the arguments is computed over its group before this is
            // evaluated (the graph lifts it out), so it is computed as
            // before. The columns (`eval_column`) evaluate every argument's
            // column and decline at any error, so this road answers there.
            if name == "coalesce" {
                for a in args {
                    let v = eval_inner(a, scope, hooks)?;
                    if !matches!(v, Value::Null) {
                        return Ok(v);
                    }
                }
                return Ok(Value::Null);
            }
            let mut vals = Vec::with_capacity(args.len());
            for a in args {
                vals.push(eval_inner(a, scope, hooks)?);
            }
            // Two vectors of two models have no likeness: `GraphHooks::may_compare`.
            if let (Some(h), [Value::Vector(a), Value::Vector(b)]) = (hooks, vals.as_slice()) {
                if matches!(name.as_str(), "vector.similarity.cosine" | "vector.similarity.euclidean") {
                    h.may_compare(name, a, b)?;
                }
            }
            // `ai.text.embed(text, provider, {space})` calls the embedding
            // provider the graph has installed — see `GraphHooks::embed`.
            if name == "ai.text.embed" {
                if vals.len() < 2 || vals.len() > 3 {
                    return Err(EvalError::Function {
                        name: name.clone(),
                        detail: format!("takes 2 or 3 arguments, got {}", vals.len()),
                    });
                }
                let text = match &vals[0] {
                    Value::Null => return Ok(Value::Null),
                    Value::Str(s) => s.clone(),
                    other => {
                        return Err(wrong_argument(name, "text must be a string", other.type_name()));
                    }
                };
                let Value::Str(provider) = &vals[1] else {
                    return Err(wrong_argument(name, "provider must be a string", vals[1].type_name()));
                };
                let config = match vals.get(2) {
                    None | Some(Value::Null) => BTreeMap::new(),
                    Some(Value::Map(m)) => m.clone(),
                    Some(other) => {
                        return Err(wrong_argument(name, "configuration must be a map", other.type_name()));
                    }
                };
                let Some(h) = hooks else {
                    return Err(EvalError::GraphDependent("ai.text.embed"));
                };
                let mut out = h.embed(&[text], provider, &config)?;
                return Ok(out.pop().unwrap_or(Value::Null));
            }
            // Of a relationship no graph has, the node made up beside it.
            if matches!(name.as_str(), "startnode" | "endnode") {
                if let Some(end) = crate::made_up::end_of(name, vals.first(), hooks)? {
                    return Ok(end);
                }
            }
            // startNode/endNode yield the whole node (so `.prop` chains work),
            // which needs the graph — resolve via hooks when present.
            if matches!(name.as_str(), "startnode" | "endnode") && !matches!(vals.first(), Some(Value::Peer { .. })) {
                match (hooks, vals.first()) {
                    (_, Some(Value::Null)) => return Ok(Value::Null),
                    (Some(h), Some(Value::Rel { src, dst, .. })) => {
                        let id = if name == "startnode" { *src } else { *dst };
                        return h.node_by_id(id);
                    }
                    _ => {}
                }
            }
            // A DATA read (labels/keys/properties) on an entity DELETEd earlier
            // in the statement raises DeletedEntityAccess. `id()`/`elementId()`
            // AND `type()` stay legal on a deleted entity (openCypher keeps the
            // relationship TYPE readable after DELETE) — all excluded here.
            if matches!(name.as_str(), "labels" | "keys" | "properties") {
                let deleted = match (hooks, vals.first()) {
                    (Some(h), Some(Value::Node { id, .. })) => h.is_deleted(*id, false),
                    (Some(h), Some(Value::Rel { id, .. })) => h.is_deleted(*id, true),
                    _ => false,
                };
                if deleted {
                    return Err(EvalError::DeletedEntity);
                }
            }
            // A node's element id is its imported identity where the graph
            // gave it one (ledger L-2348): asked of the graph, which alone
            // knows. Without one, or without a graph, `n:<id>` as always.
            if name == "elementid" {
                if let (Some(h), [Value::Node { id, .. }]) = (hooks, vals.as_slice()) {
                    if let Some(imported) = h.node_element_id(*id)? {
                        return Ok(Value::Str(imported));
                    }
                }
                if let (Some(h), [Value::Rel { id, .. }]) = (hooks, vals.as_slice()) {
                    if let Some(own) = h.rel_element_id(*id) {
                        return Ok(Value::Str(own));
                    }
                }
            }
            // What it builds is charged, before it builds it where it can be many times what it is handed, and its
            // result held to the nesting depth (`call_charged`, ledger L-2367).
            call_charged(name, vals, scope.now_ms, scope.zones.as_deref())
        }
        Expr::Case {
            subject,
            arms,
            otherwise,
        } => {
            let subject = subject
                .as_ref()
                .map(|e| eval_inner(e, scope, hooks))
                .transpose()?;
            for (when, then) in arms {
                let fired = match &subject {
                    // The simple form matches by = (three-valued; Unknown
                    // does not fire the arm).
                    Some(s) => s.eq3(&eval_inner(when, scope, hooks)?) == Truth::True,
                    None => truth_of(&eval_inner(when, scope, hooks)?, "CASE WHEN")? == Truth::True,
                };
                if fired {
                    return eval_inner(then, scope, hooks);
                }
            }
            match otherwise {
                Some(e) => eval_inner(e, scope, hooks),
                None => Ok(Value::Null),
            }
        }
        Expr::ListComp {
            var,
            source,
            filter,
            map,
        } => {
            let source = match eval_inner(source, scope, hooks)? {
                Value::Null => return Ok(Value::Null),
                Value::List(items) => items,
                other => {
                    return Err(EvalError::Type {
                        what: "list comprehension source".to_string(),
                        got: other.type_name().to_string(),
                    });
                }
            };
            // MEMBERSHIP AGAINST A LOOP-INVARIANT LIST IS HOISTED TO A SET.
            //
            // `[n IN far WHERE NOT n IN near]` evaluates `n IN near` once per
            // element of `far`, and `IN` is a LINEAR SCAN, so the comprehension
            // costs |far| x |near|. SNB BI's bi10 is 22,842 x 17,743 — 405
            // MILLION `eq3` calls. Measured at SF3 on 2026-09-15 it did not
            // finish in 300 s, while the two variable-length expansions that
            // BUILD those lists took 1 s and 0 s: the traversal was never the
            // cost, the set difference was. Neo4j answers the whole query in
            // 0 s.
            //
            // Narrow deliberately, on two axes:
            //
            //  * the haystack must be a bare VARIABLE or PARAMETER, which
            //    cannot mention the comprehension variable, so evaluating it
            //    once is sound without a free-variable walk;
            //  * every element must be a NODE, because nodes compare by
            //    IDENTITY (`eq3` on two nodes is `a.id == b.id`) and a set of
            //    ids is then EXACTLY equivalent. `eq3` over other types is not:
            //    Int and Float coerce, DateTimes compare by instant, Times
            //    normalise their offset, Lists recurse. A set keyed on anything
            //    coarser would change answers silently, which is worse than
            //    being slow.
            //
            // A non-node item falls through to the generic path per item, so
            // a mixed source list still answers exactly as the scan does.
            let hoisted: Option<(std::collections::BTreeSet<u64>, bool)> = match filter {
                Some(f) => {
                    let (negated, inner_f) = match f.as_ref() {
                        Expr::Not(a) => (true, a.as_ref()),
                        other => (false, other),
                    };
                    match inner_f {
                        Expr::In(needle, haystack)
                            if matches!(needle.as_ref(), Expr::Var(v) if v == var)
                                && matches!(
                                    haystack.as_ref(),
                                    Expr::Var(_) | Expr::Param(_)
                                ) =>
                        {
                            match eval_inner(haystack, scope, hooks)? {
                                Value::List(items)
                                    if !items.is_empty()
                                        && items
                                            .iter()
                                            .all(|v| matches!(v, Value::Node { .. })) =>
                                {
                                    counted!(
                                        "cypher.comprehension membership hoisted to a set"
                                    );
                                    let ids: std::collections::BTreeSet<u64> = items
                                        .iter()
                                        .filter_map(|v| match v {
                                            Value::Node { id, .. } => Some(*id),
                                            _ => None,
                                        })
                                        .collect();
                                    Some((ids, negated))
                                }
                                _ => None,
                            }
                        }
                        _ => None,
                    }
                }
                None => None,
            };

            // Each element settles the account at what the list now holds —
            // its slot and what the element retains — so what a filter or a
            // map builds and drops is not held against the next element. A
            // filter's input is a list built elsewhere.
            // Every value of the source comes out where nothing filters it:
            // one buffer of its length (ledger L-2622). A filter's bound is
            // not a length, so a filtered one grows, charged.
            let mut out = if filter.is_none() && hoisted.is_none() { list_with_exactly(source.len())? } else { Vec::new() };
            let mut inner = scope.child();
            let bounded = list_allowance().is_some();
            for (i, item) in source.iter().enumerate() {
                crate::cancel::checkpoint(i)?;
                if let Some((ids, negated)) = &hoisted {
                    if let Value::Node { id, .. } = item {
                        // `n IN near` keeps members; `NOT n IN near` keeps
                        // non-members. Same answer the scan gives.
                        if ids.contains(id) == *negated {
                            continue;
                        }
                        let mark = list_spent();
                        let copied = copies();
                        let v = match map {
                            Some(m) => {
                                inner.bind(var, item.clone());
                                eval_inner(m, &inner, hooks)?
                            }
                            None => {
                                charge_copy(item, true)?;
                                item.clone()
                            }
                        };
                        if bounded {
                            settle_list(mark, 1 + retained(&v), || "a list comprehension".to_string())?;
                        }
                        keep_copies(copied, &v)?;
                        grow_list(&mut out, 1)?;
                        out.push(v);
                        continue;
                    }
                }
                let mark = list_spent();
                let copied = copies();
                inner.bind(var, item.clone());
                if let Some(f) = filter {
                    if truth_of(&eval_inner(f, &inner, hooks)?, "comprehension WHERE")?
                        != Truth::True
                    {
                        if bounded {
                            settle_list(mark, 0, || "a list comprehension".to_string())?;
                        }
                        hold_copies(copied)?;
                        continue;
                    }
                }
                let v = match map {
                    Some(m) => eval_inner(m, &inner, hooks)?,
                    None => {
                        charge_copy(item, true)?;
                        item.clone()
                    }
                };
                if bounded {
                    settle_list(mark, 1 + retained(&v), || "a list comprehension".to_string())?;
                }
                keep_copies(copied, &v)?;
                grow_list(&mut out, 1)?;
                out.push(v);
            }
            shallow(Value::List(out.into()), "a list comprehension")
        }
        Expr::HasLabels { of, labels } => match eval_inner(of, scope, hooks)? {
            Value::Null => Ok(Value::Null),
            Value::Peer { value, .. } => match *value {
                Value::Node { labels: have, .. } => Ok(Value::Bool(labels.iter().all(|l| have.contains(l)))),
                Value::Rel { rel_type, .. } => Ok(Value::Bool(labels.iter().all(|l| *l == rel_type))),
                other => Err(EvalError::Type {
                    what: "a label predicate".to_string(),
                    got: other.type_name().to_string(),
                }),
            },
            Value::Node { labels: have, .. } => {
                Ok(Value::Bool(labels.iter().all(|l| have.contains(l))))
            }
            // `r:T` on a relationship tests its single TYPE (openCypher shares the
            // `:X` syntax); a rel can match only a one-element, equal predicate.
            Value::Rel { rel_type, .. } => Ok(Value::Bool(labels.iter().all(|l| *l == rel_type))),
            other => Err(EvalError::Type {
                what: "a label predicate".to_string(),
                got: other.type_name().to_string(),
            }),
        },
        Expr::PatternPredicate(path) => match hooks {
            Some(h) => h.exists(
                &crate::stmt::SubqueryBody::Pattern {
                    pattern: crate::stmt::Pattern {
                        paths: vec![(**path).clone()],
                    },
                    where_: None,
                    bare: true,
                },
                scope,
            ),
            None => Err(EvalError::GraphDependent("a pattern predicate")),
        },
        Expr::ListPredicate {
            kind,
            var,
            source,
            filter,
        } => {
            use crate::ast::ListPredicateKind as K;
            let items = match eval_inner(source, scope, hooks)? {
                Value::Null => return Ok(Value::Null),
                Value::List(items) => items,
                other => {
                    return Err(EvalError::Type {
                        what: "a list predicate".to_string(),
                        got: other.type_name().to_string(),
                    });
                }
            };
            let mut inner = scope.child();
            let (mut trues, mut unknowns, mut falses) = (0usize, 0usize, 0usize);
            for (i, item) in items.iter().enumerate() {
                crate::cancel::checkpoint(i)?;
                inner.bind(var, item.clone());
                // A quantifier STOPS AT THE ELEMENT THAT DECIDES IT, in the
                // list's order, as Neo4j's do (ledger L-2251): what a later
                // element would raise is never met, and what an earlier one
                // raised has been raised. `any(x IN [1, 0] WHERE 1/x > 0)` is
                // true, and over `[0, 1]` it is a division by zero.
                match truth_of(&eval_inner(filter, &inner, hooks)?, "a list predicate")? {
                    Truth::True => {
                        trues += 1;
                        match kind {
                            K::Any => return Ok(Value::Bool(true)),
                            K::None => return Ok(Value::Bool(false)),
                            K::Single if trues > 1 => return Ok(Value::Bool(false)),
                            K::Single | K::All => {}
                        }
                    }
                    Truth::Unknown => unknowns += 1,
                    Truth::False => {
                        falses += 1;
                        if matches!(kind, K::All) {
                            return Ok(Value::Bool(false));
                        }
                    }
                }
            }
            // openCypher's three-valued quantifiers.
            Ok(match kind {
                K::Any => {
                    if trues > 0 {
                        Value::Bool(true)
                    } else if unknowns > 0 {
                        Value::Null
                    } else {
                        Value::Bool(false)
                    }
                }
                K::All => {
                    if falses > 0 {
                        Value::Bool(false)
                    } else if unknowns > 0 {
                        Value::Null
                    } else {
                        Value::Bool(true)
                    }
                }
                K::None => {
                    if trues > 0 {
                        Value::Bool(false)
                    } else if unknowns > 0 {
                        Value::Null
                    } else {
                        Value::Bool(true)
                    }
                }
                K::Single => {
                    // Two definite matches already make `single` FALSE — no unknown
                    // can change that. Only when trues ∈ {0,1} can an unknown tip
                    // the count, leaving the result NULL.
                    if trues > 1 {
                        Value::Bool(false)
                    } else if unknowns > 0 {
                        Value::Null
                    } else {
                        Value::Bool(trues == 1)
                    }
                }
            })
        }
        Expr::MapProjection { of, items } => map_projection(of, items, scope, hooks),
        Expr::ExistsSub(body) => match hooks {
            Some(h) => h.exists(body, scope),
            None => Err(EvalError::GraphDependent("EXISTS {}")),
        },
        Expr::CountSub(body) => match hooks {
            Some(h) => h.count(body, scope),
            None => Err(EvalError::GraphDependent("COUNT {}")),
        },
        Expr::RowsSub(body) => match hooks {
            Some(h) => shallow(h.rows(body, scope)?, "COLLECT {}"),
            None => Err(EvalError::GraphDependent("COLLECT {}")),
        },
        Expr::PatternComp { path, filter, map } => match hooks {
            // The list is charged as it is gathered, and there: settled here by
            // what it holds alone, one its memo keeps as well counted nothing.
            Some(h) => shallow(h.pattern_comp(path, filter.as_deref(), map, scope)?, "a pattern comprehension"),
            None => Err(EvalError::GraphDependent("a pattern comprehension")),
        },
        Expr::Reduce {
            acc,
            init,
            var,
            source,
            step,
        } => {
            let source = match eval_inner(source, scope, hooks)? {
                Value::Null => return Ok(Value::Null),
                Value::List(items) => items,
                other => {
                    return Err(EvalError::Type {
                        what: "reduce source".to_string(),
                        got: other.type_name().to_string(),
                    });
                }
            };
            let mut inner = scope.child();
            // The accumulator is all a reduce keeps: each step's value
            // replaces the last, so the account settles at what it holds.
            let bounded = list_allowance().is_some();
            let mark = list_spent();
            // So the copies, once they are twice what it held at the last
            // look: sized at each step, a long fold would be walked once a step.
            let copied = copies();
            let mut accum = eval_inner(init, scope, hooks)?;
            let mut look_at = copied.saturating_add(COPY_METER_EVERY);
            for (i, item) in source.iter().enumerate() {
                crate::cancel::checkpoint(i)?;
                if bounded {
                    settle_list(mark, retained(&accum), || "a reduce".to_string())?;
                }
                if copies() >= look_at {
                    keep_copies(copied, &accum)?;
                    look_at = copies().saturating_add(copies() - copied).saturating_add(COPY_METER_EVERY);
                }
                inner.bind(acc, accum);
                inner.bind(var, item.clone());
                accum = eval_inner(step, &inner, hooks)?;
            }
            if bounded {
                settle_list(mark, retained(&accum), || "a reduce".to_string())?;
            }
            keep_copies(copied, &accum)?;
            Ok(accum)
        }
    }
}

/// The error of a function given a value of a KIND it does not take: `takes`
/// says which it does, `got` what it was given, and never the value.
///
/// THE RULE for every function: a value of the wrong kind is
/// [`EvalError::Type`], by this or [`wrong_argument`]; one of the right kind
/// that will not do (a negative length, a step of 0, a form nobody knows) and a
/// wrong number of arguments are [`EvalError::Function`], as is a field of a map
/// or an item of a list that will not do. APOC's functions have the second for
/// every failure: whatever fails one is a failed call.
fn wrong_kind(name: &str, takes: &str, got: impl Into<String>) -> EvalError {
    EvalError::Type {
        what: format!("{name}(), which {takes}"),
        got: got.into(),
    }
}

/// [`wrong_kind`] of an argument with a name of its own: `must` says what it has
/// to be.
fn wrong_argument(name: &str, must: &str, got: impl Into<String>) -> EvalError {
    EvalError::Type {
        what: format!("{name}(), whose {must}"),
        got: got.into(),
    }
}

fn truth_of(v: &Value, what: &str) -> Result<Truth, EvalError> {
    v.truth().ok_or_else(|| EvalError::Type {
        what: what.to_string(),
        got: v.type_name().to_string(),
    })
}

/// A number where Neo4j's run time takes an integer, as it takes one (ledger L-2365): an Integer as it is, and a Float
/// truncated toward zero exactly as Java's `(long)` cast truncates it: NaN is 0, and a Float past an i64's range (an
/// infinity among them) is that range's nearest end. Rust's `as` from `f64` to `i64` is that cast. Anything else is no
/// integer here: `None`, and the caller refuses it, as Neo4j does a String or a Boolean.
///
/// Only at the sites where Neo4j's run time takes a Float: a slice's bounds, `substring()`'s start and length, `left()`'s
/// and `right()`'s length, and `range()`'s start, end and step. Neo4j refuses a Float as a list index, in `SKIP` or
/// `LIMIT`, and as a temporal's component, and so does engram: those sites take an Integer alone. Measured on Neo4j
/// 5.26.27 with a parameter (`a_float_where_an_integer_is_wanted_is_taken_as_neo4j_takes_it`).
fn integer_argument(v: &Value) -> Option<i64> {
    match v {
        Value::Int(i) => Some(*i),
        Value::Float(f) => Some(*f as i64),
        _ => None,
    }
}

/// Whether `n`, after [`integer_argument`], is one Neo4j takes as a slice's bound or as `substring()`'s start or length:
/// a 32-bit integer. Neo4j refuses any other ("Expected an integer between -2147483648 and 2147483647"), an Integer as
/// much as a Float, and so does engram. `left()`, `right()` and `range()` hold theirs to no such range.
fn within_a_32_bit_integer(n: i64) -> bool {
    i32::try_from(n).is_ok()
}

fn slice(of: Value, from: Option<Value>, to: Option<Value>) -> Result<Value, EvalError> {
    let items = match of {
        Value::Null => return Ok(Value::Null),
        Value::List(items) => items,
        other => {
            return Err(EvalError::Type {
                what: "slice".to_string(),
                got: other.type_name().to_string(),
            });
        }
    };
    let n = items.len() as i64;
    let clamp = |v: Option<Value>, default: i64| -> Result<Option<i64>, EvalError> {
        match v {
            None => Ok(Some(default)),
            Some(Value::Null) => Ok(None),
            Some(v) => match integer_argument(&v) {
                Some(i) if within_a_32_bit_integer(i) => {
                    let i = if i < 0 { i + n } else { i };
                    Ok(Some(i.clamp(0, n)))
                }
                Some(i) => Err(EvalError::Type {
                    what: "slice bound".to_string(),
                    got: format!(
                        "{i}, and a bound is an integer between {} and {}",
                        i32::MIN,
                        i32::MAX
                    ),
                }),
                None => Err(EvalError::Type {
                    what: "slice bound".to_string(),
                    got: v.type_name().to_string(),
                }),
            },
        }
    };
    let (Some(lo), Some(hi)) = (clamp(from, 0)?, clamp(to, n)?) else {
        // A null bound nulls the slice — openCypher.
        return Ok(Value::Null);
    };
    if lo >= hi {
        return Ok(Value::List(Vec::new().into()));
    }
    // A copy of its length, charged before it is made (ledger L-2622): a
    // slice of a list as long as the share was a whole copy, never charged.
    let (lo, hi) = (lo as usize, hi as usize);
    let len = hi - lo;
    let _building = Building::tell(len);
    charge_list(len, || format!("a slice of {len} values"))?;
    charge_copies(&items[lo..hi])?;
    Ok(Value::List(items[lo..hi].to_vec().into()))
}

/// ONE COMPARISON of two values, three-valued: `=`, `<>`, `<`, `<=`, `>` and
/// `>=`. `None` for any other operator.
///
/// The one place the six are decided. The evaluator (`bin`) answers a
/// comparison by it, and so does the column-at-a-time evaluator of the graph
/// crate; a copy of these arms there once lacked the NaN rule, and a stored
/// NaN was kept by `>=` and `<=` (ledger L-2261).
///
/// A NaN IS UNORDERED: `<`, `<=`, `>` and `>=` between a NaN and another
/// NUMBER are all False (IEEE, openCypher, Neo4j), not the negation a total
/// order would give: `NaN >= 1` is not `NOT (NaN < 1)`. A NaN against a
/// NON-number stays a comparison across kinds (Null), so both sides must be
/// numbers for the rule to apply. `=` is never True of a NaN and `<>`
/// always is, by `eq3`.
#[must_use]
pub fn comparison(op: BinOp, l: &Value, r: &Value) -> Option<Value> {
    use BinOp::*;
    let numeric = |v: &Value| matches!(v, Value::Int(_) | Value::Float(_));
    let nan = numeric(l)
        && numeric(r)
        && (matches!(l, Value::Float(f) if f.is_nan()) || matches!(r, Value::Float(f) if f.is_nan()));
    Some(match op {
        Eq => l.eq3(r).to_value(),
        Neq => (!l.eq3(r)).to_value(),
        Lt | Ge | Gt | Le if nan => Value::Bool(false),
        Lt => l.lt3(r).to_value(),
        Ge => (!l.lt3(r)).to_value(),
        Gt => r.lt3(l).to_value(),
        Le => (!r.lt3(l)).to_value(),
        _ => return None,
    })
}

fn bin(op: BinOp, l: Value, r: Value) -> Result<Value, EvalError> {
    use BinOp::*;
    // Comparisons first: they have their own null story.
    if let Some(answer) = comparison(op, &l, &r) {
        return Ok(answer);
    }
    if matches!(op, Regex) {
        // Null on either side propagates, and does so BEFORE the type
        // check: `null =~ 3` is null, not a type error, because the
        // comparison never happens.
        if matches!(l, Value::Null) || matches!(r, Value::Null) {
            return Ok(Value::Null);
        }
        let (Value::Str(text), Value::Str(pattern)) = (&l, &r) else {
            return Err(EvalError::Type {
                what: "=~".to_string(),
                got: if matches!(l, Value::Str(_)) {
                    r.type_name().to_string()
                } else {
                    l.type_name().to_string()
                },
            });
        };
        let re = crate::regex::compile_cached(pattern).map_err(|e| EvalError::Regex {
            pattern: pattern.clone(),
            detail: e.to_string(),
        })?;
        // The matcher is a finite automaton, so matching itself cannot
        // fail: everything that can go wrong went wrong at compile time,
        // above. There is deliberately no "gave up" answer here — a
        // refusal reported as a non-match would silently drop the rows
        // that do match.
        return Ok(Value::Bool(re.is_full_match(text)));
    }
    // Everything else propagates null.
    if matches!(l, Value::Null) || matches!(r, Value::Null) {
        return Ok(Value::Null);
    }
    // What a text begins with, ends with or contains is null of what is no text, a time among it.
    let is_of_texts = matches!(op, StartsWith | EndsWith | Contains);
    if !is_of_texts && (is_temporal(&l) || is_temporal(&r)) {
        return temporal_bin(op, l, r);
    }
    match op {
        Add => match (l, r) {
            (Value::Int(a), Value::Int(b)) => a
                .checked_add(b)
                .map(Value::Int)
                .ok_or(EvalError::Overflow("+")),
            (Value::Float(a), Value::Float(b)) => Ok(Value::Float(a + b)),
            (Value::Int(a), Value::Float(b)) => Ok(Value::Float(a as f64 + b)),
            (Value::Float(a), Value::Int(b)) => Ok(Value::Float(a + b as f64)),
            // A string is charged before it is built, as a list is: a reduce
            // that doubles one built 2^40 bytes (the review of #28).
            (Value::Str(a), Value::Str(b)) => {
                charge_str(a.len().saturating_add(b.len()), || "a string concatenation".to_string())?;
                Ok(Value::Str(a + &b))
            }
            (Value::Str(a), Value::Int(b)) => {
                charge_str(a.len().saturating_add(24), || "a string concatenation".to_string())?;
                Ok(Value::Str(format!("{a}{b}")))
            }
            // A float joins a string as `toString` writes it (ledger L-2259).
            (Value::Str(a), Value::Float(b)) => {
                charge_str(a.len().saturating_add(32), || "a string concatenation".to_string())?;
                Ok(Value::Str(format!("{a}{}", crate::float_text(b))))
            }
            (Value::Int(a), Value::Str(b)) => {
                charge_str(b.len().saturating_add(24), || "a string concatenation".to_string())?;
                Ok(Value::Str(format!("{a}{b}")))
            }
            (Value::Float(a), Value::Str(b)) => {
                charge_str(b.len().saturating_add(32), || "a string concatenation".to_string())?;
                Ok(Value::Str(format!("{}{b}", crate::float_text(a))))
            }
            (Value::List(mut a), Value::List(b)) => {
                // `make_mut` copies ONLY when the list is genuinely shared, so
                // the common `xs + [y]` on a list nobody else holds still
                // appends in place. A copy is charged whole: it is a new list.
                charge_list(grown(&a, b.len()), || "a list concatenation".to_string())?;
                if let Some(own) = std::sync::Arc::get_mut(&mut a) {
                    charge_copies(&b)?;
                    grow_list(own, b.len())?;
                    own.extend(b.iter().cloned());
                } else {
                    // Shared: a new list of exactly both (ledger L-2622).
                    charge_copies(&a)?;
                    charge_copies(&b)?;
                    let mut both = list_with_exactly(a.len().saturating_add(b.len()))?;
                    both.extend(a.iter().cloned());
                    both.extend(b.iter().cloned());
                    a = std::sync::Arc::new(both);
                }
                Ok(Value::List(a))
            }
            (Value::List(mut a), b) => {
                charge_list(grown(&a, 1), || "a list concatenation".to_string())?;
                // Appending a value that itself nests (a map, a node) puts it
                // one level further in than it was — the one way `+` adds a
                // level, where joining two lists only merges theirs.
                let wraps = nests(&b);
                if let Some(own) = std::sync::Arc::get_mut(&mut a) {
                    grow_list(own, 1)?;
                    own.push(b);
                } else {
                    charge_copies(&a)?;
                    let mut both = list_with_exactly(a.len().saturating_add(1))?;
                    both.extend(a.iter().cloned());
                    both.push(b);
                    a = std::sync::Arc::new(both);
                }
                if wraps {
                    return shallow(Value::List(a), "a list concatenation");
                }
                Ok(Value::List(a))
            }
            // scalar + list prepends (openCypher list concatenation is symmetric:
            // `x + [a]` = `[x, a]`), mirroring the list-append arm above.
            (b, Value::List(mut a)) => {
                charge_list(grown(&a, 1), || "a list concatenation".to_string())?;
                let wraps = nests(&b);
                if let Some(own) = std::sync::Arc::get_mut(&mut a) {
                    grow_list(own, 1)?;
                    own.insert(0, b);
                } else {
                    charge_copies(&a)?;
                    let mut both = list_with_exactly(a.len().saturating_add(1))?;
                    both.push(b);
                    both.extend(a.iter().cloned());
                    a = std::sync::Arc::new(both);
                }
                if wraps {
                    return shallow(Value::List(a), "a list concatenation");
                }
                Ok(Value::List(a))
            }
            (a, b) => Err(EvalError::Type {
                what: "+".to_string(),
                got: format!("{} + {}", a.type_name(), b.type_name()),
            }),
        },
        Sub => num_op(l, r, "-", i64::checked_sub, |a, b| a - b),
        Mul => num_op(l, r, "*", i64::checked_mul, |a, b| a * b),
        Div => match (l, r) {
            (Value::Int(_), Value::Int(0)) => Err(EvalError::DivisionByZero),
            (Value::Int(a), Value::Int(b)) => a
                .checked_div(b)
                .map(Value::Int)
                .ok_or(EvalError::Overflow("/")),
            (a, b) => float_op(a, b, "/", |a, b| a / b),
        },
        Mod => match (l, r) {
            (Value::Int(_), Value::Int(0)) => Err(EvalError::DivisionByZero),
            (Value::Int(a), Value::Int(b)) => a
                .checked_rem(b)
                .map(Value::Int)
                .ok_or(EvalError::Overflow("%")),
            (a, b) => float_op(a, b, "%", |a, b| a % b),
        },
        Pow => float_op(l, r, "^", f64::powf),
        StartsWith => str_op(l, r, "STARTS WITH", |a, b| a.starts_with(b)),
        EndsWith => str_op(l, r, "ENDS WITH", |a, b| a.ends_with(b)),
        Contains => str_op(l, r, "CONTAINS", |a, b| a.contains(b)),
        Eq | Neq | Lt | Le | Gt | Ge | Regex => unreachable!("handled above"),
    }
}

fn num_op(
    l: Value,
    r: Value,
    name: &'static str,
    int: impl Fn(i64, i64) -> Option<i64>,
    float: impl Fn(f64, f64) -> f64,
) -> Result<Value, EvalError> {
    match (l, r) {
        (Value::Int(a), Value::Int(b)) => {
            int(a, b).map(Value::Int).ok_or(EvalError::Overflow(name))
        }
        (a, b) => float_op(a, b, name, float),
    }
}

fn float_op(
    l: Value,
    r: Value,
    name: &'static str,
    f: impl Fn(f64, f64) -> f64,
) -> Result<Value, EvalError> {
    let as_f = |v: &Value| match v {
        Value::Int(i) => Some(*i as f64),
        Value::Float(x) => Some(*x),
        _ => None,
    };
    match (as_f(&l), as_f(&r)) {
        (Some(a), Some(b)) => Ok(Value::Float(f(a, b))),
        _ => Err(EvalError::Type {
            what: name.to_string(),
            got: format!("{} {name} {}", l.type_name(), r.type_name()),
        }),
    }
}

fn str_op(
    l: Value,
    r: Value,
    name: &'static str,
    f: impl Fn(&str, &str) -> bool,
) -> Result<Value, EvalError> {
    match (l, r) {
        (Value::Str(a), Value::Str(b)) => Ok(Value::Bool(f(&a, &b))),
        // A non-string operand yields NULL (openCypher), not a type error — null
        // operands were already short-circuited by the caller. `let _ = name;`
        // keeps the label for callers that still format it.
        _ => {
            let _ = name;
            Ok(Value::Null)
        }
    }
}

// ─── The function registry ──────────────────────────────────────────────────

/// A state for one thread's `rand()`: eight bytes of the operating system's
/// random source, as [`random_uuid`] reads it, once in the thread's life.
fn fresh_rand_state() -> u64 {
    let mut b = [0u8; 8];
    rand_state_from(getrandom::getrandom(&mut b).ok().map(|()| u64::from_le_bytes(b)))
}

/// `drawn`, or a numbered state where the source failed or gave zero, which
/// xorshift would keep for ever. The numbers are this process's own count of
/// such states, each spread over 64 bits by splitmix64's finaliser. That is
/// one to one and no number is handed out twice, so no two threads can be
/// given the same one; but the first is the same at each start of a process
/// whose source fails.
fn rand_state_from(drawn: Option<u64>) -> u64 {
    static NUMBERED: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    if let Some(state) = drawn.filter(|s| *s != 0) {
        return state;
    }
    loop {
        let n = NUMBERED.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let mut z = 0x2545_F491_4F6C_DD1D_u64.wrapping_add(n.wrapping_mul(0x9E37_79B9_7F4A_7C15));
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^= z >> 31;
        // One number in 2^64 gives zero: the next is taken.
        if z != 0 {
            return z;
        }
    }
}

thread_local! {
    /// Per-thread xorshift state for `rand()`, seeded once: a draw makes no
    /// system call. Every thread began from one fixed seed, so the workers of
    /// a parallel statement drew the same numbers as each other, and a
    /// statement run on new threads the same as the one before it (ledger
    /// L-2760). No benchmark / determinism query calls it, so the two-process
    /// digest is unaffected.
    static RAND_STATE: std::cell::Cell<u64> = std::cell::Cell::new(fresh_rand_state());
}

/// A uniform pseudo-random `f64` in `[0, 1)`.
fn next_rand() -> f64 {
    RAND_STATE.with(|s| {
        let mut x = s.get();
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        s.set(x);
        (x >> 11) as f64 / (1u64 << 53) as f64
    })
}

/// A version 4 UUID, lower-case and hyphenated, as Neo4j's `randomUUID()`
/// gives one (`java.util.UUID.randomUUID`, from a `SecureRandom`): 122 bits
/// read from the operating system's random source on every call. Not from
/// `rand()`'s generator, whose next values can be told from a few it gave: an id minted with it must not be guessable from another, and
/// the value a guarded write stamps to take a node's write lock must be new on
/// every attempt. No state, so the determinism digest is unaffected.
fn random_uuid() -> Result<String, getrandom::Error> {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut b = [0u8; 16];
    getrandom::getrandom(&mut b)?;
    b[6] = (b[6] & 0x0f) | 0x40; // version 4
    b[8] = (b[8] & 0x3f) | 0x80; // the RFC 9562 variant
    let mut s = String::with_capacity(36);
    for (i, byte) in b.iter().enumerate() {
        if matches!(i, 4 | 6 | 8 | 10) {
            s.push('-');
        }
        s.push(char::from(HEX[usize::from(byte >> 4)]));
        s.push(char::from(HEX[usize::from(byte & 0x0f)]));
    }
    Ok(s)
}

fn arity(name: &str, args: &[Value], n: usize) -> Result<(), EvalError> {
    if args.len() != n {
        return Err(EvalError::Function {
            name: name.to_string(),
            detail: format!("takes {n} argument(s), got {}", args.len()),
        });
    }
    Ok(())
}

/// Is `name` an AGGREGATE function (`count`/`collect`/`sum`/…)? Aggregates fold
/// across rows and are never per-element scalar calls — the columnar evaluator
/// uses this to keep them out of its single-var scalar-`Call` path.
pub fn is_aggregate_fn(name: &str) -> bool {
    AGGREGATES.contains(&name)
}

/// Is `name` a KNOWN scalar or aggregate function? A STATIC predicate so
/// `RETURN foo(x)` raises `UnknownFunction` at validation time even when no row
/// ever evaluates the call (an empty match). It probes the scalar registry with
/// no arguments: ONLY a genuinely unknown name yields `UnknownFunction` — a real
/// function returns an arity/type error (or a value), which still proves it is
/// registered. `now_ms` is pinned so a temporal builtin cannot fault on a
/// missing clock. The only builtin that mutates state is `rand` (it advances a
/// thread-local RNG); it and `randomUUID` (which reads the operating system's
/// random source) are non-deterministic by contract and absent from the
/// determinism / benchmark corpora, so probing them does not move the digest.
pub fn is_known_function(name: &str) -> bool {
    is_aggregate_fn(name)
        || !matches!(
            call_function_uncharged(name, Vec::new(), Some(0), None),
            Err(EvalError::UnknownFunction(_))
        )
}

/// Apply a SCALAR built-in to already-evaluated argument values — the per-element
/// seam the columnar evaluator (`eval_column`) uses to compute a scalar `Call`
/// over a column (e.g. `toInteger(x.prop)` as an ORDER BY key), reusing the EXACT
/// registry `eval_with` uses so the columnar and per-tuple paths stay
/// byte-identical. Refuses an aggregate (`count`/`collect`/…) — not a scalar fn.
///
/// HELD TO THE LIST RULE as `eval_with` is (ledger L-2367): each call is an evaluation of its own, opened and
/// settled as `eval_with` opens and settles one, and what it builds is charged through `call_charged`, before it
/// builds it where it can be many times what it is handed, and told to the statement's memory meter. So a column
/// of calls is charged a call at a time, as the per-row evaluator charges a row at a time, and a call past the
/// allowance is refused here as it is there.
pub fn apply_scalar_fn(
    name: &str,
    args: Vec<Value>,
    now_ms: Option<i64>,
    zones: Option<&dyn crate::temporal::ZoneProvider>,
) -> Result<Value, EvalError> {
    if AGGREGATES.contains(&name) {
        return Err(EvalError::AggregateInScalarContext(name.to_string()));
    }
    let _evaluation = Evaluation::enter();
    let mark = list_spent();
    let v = call_charged(name, args, now_ms, zones)?;
    if list_spent() > mark {
        settle_list(mark, retained(&v), || format!("{name}()"))?;
    }
    Ok(v)
}

/// The ordinal day of the Monday that starts the ISO week-year containing
/// `(y, mo, d)`. The ISO week-year is the year of that week's Thursday; its
/// week 1 always contains Jan 4, so the start is the Monday on/before Jan 4.
fn iso_weekyear_start(y: i64, mo: u32, d: u32) -> i64 {
    let days = crate::temporal::days_from_civil(y, mo, d);
    let thursday = days - (days + 3).rem_euclid(7) + 3;
    let iso_wy = crate::temporal::civil_from_days(thursday).0;
    let jan4 = crate::temporal::days_from_civil(iso_wy, 1, 4);
    jan4 - (jan4 + 3).rem_euclid(7)
}

/// The LOCAL `(year, month, day)` of a temporal value — a date's own date, or a
/// datetime's date read in its own offset (a named-zone datetime uses its stored
/// offset). `None` for a value that carries no date (a time).
fn local_date_of(v: &Value) -> Option<(i64, u32, u32)> {
    use crate::temporal::civil_from_days;
    match v {
        Value::Date(days) => Some(civil_from_days(*days)),
        Value::LocalDateTime { epoch_seconds, .. } => {
            Some(civil_from_days(epoch_seconds.div_euclid(86_400)))
        }
        Value::DateTime {
            epoch_seconds,
            offset_seconds,
            ..
        } => {
            let local = epoch_seconds + *offset_seconds as i64;
            Some(civil_from_days(local.div_euclid(86_400)))
        }
        _ => None,
    }
}

/// The full LOCAL wall-clock breakdown of a temporal, for truncation.
struct DtParts {
    y: i64,
    mo: u32,
    d: u32,
    h: u32,
    mi: u32,
    s: u32,
    nanos: u32,
    offset: i32,
    zone: Option<String>,
}

/// Decompose a `Date`/`DateTime`/`LocalDateTime` into local wall-clock parts.
fn local_datetime_parts(v: &Value) -> Option<DtParts> {
    let (local, nanos, offset, zone) = match v {
        Value::DateTime {
            epoch_seconds,
            nanos,
            offset_seconds,
            zone,
        } => (
            epoch_seconds + *offset_seconds as i64,
            *nanos,
            *offset_seconds,
            zone.clone(),
        ),
        Value::LocalDateTime {
            epoch_seconds,
            nanos,
        } => (*epoch_seconds, *nanos, 0, None),
        Value::Date(days) => (days * 86_400, 0, 0, None),
        _ => return None,
    };
    let days = local.div_euclid(86_400);
    let tod = local.rem_euclid(86_400);
    let (y, mo, d) = crate::temporal::civil_from_days(days);
    Some(DtParts {
        y,
        mo,
        d,
        h: (tod / 3600) as u32,
        mi: ((tod % 3600) / 60) as u32,
        s: (tod % 60) as u32,
        nanos,
        offset,
        zone,
    })
}

/// Truncate `p` in place to `unit` (date units zero the time; time units keep it).
fn truncate_dt(unit: &str, p: &mut DtParts) -> Result<(), String> {
    let zero_time = |p: &mut DtParts| {
        p.h = 0;
        p.mi = 0;
        p.s = 0;
        p.nanos = 0;
    };
    match unit {
        "millennium" => {
            p.y = p.y.div_euclid(1000) * 1000;
            p.mo = 1;
            p.d = 1;
            zero_time(p);
        }
        "century" => {
            p.y = p.y.div_euclid(100) * 100;
            p.mo = 1;
            p.d = 1;
            zero_time(p);
        }
        "decade" => {
            p.y = p.y.div_euclid(10) * 10;
            p.mo = 1;
            p.d = 1;
            zero_time(p);
        }
        "year" => {
            p.mo = 1;
            p.d = 1;
            zero_time(p);
        }
        "quarter" => {
            p.mo = ((p.mo - 1) / 3) * 3 + 1;
            p.d = 1;
            zero_time(p);
        }
        "month" => {
            p.d = 1;
            zero_time(p);
        }
        "week" => {
            let days = crate::temporal::days_from_civil(p.y, p.mo, p.d);
            let dow = (days + 3).rem_euclid(7);
            let (y, m, d) = crate::temporal::civil_from_days(days - dow);
            p.y = y;
            p.mo = m;
            p.d = d;
            zero_time(p);
        }
        "weekyear" => {
            let (y, m, d) = crate::temporal::civil_from_days(iso_weekyear_start(p.y, p.mo, p.d));
            p.y = y;
            p.mo = m;
            p.d = d;
            zero_time(p);
        }
        "day" => zero_time(p),
        "hour" => {
            p.mi = 0;
            p.s = 0;
            p.nanos = 0;
        }
        "minute" => {
            p.s = 0;
            p.nanos = 0;
        }
        "second" => p.nanos = 0,
        "millisecond" => p.nanos = p.nanos / 1_000_000 * 1_000_000,
        "microsecond" => p.nanos = p.nanos / 1_000 * 1_000,
        other => return Err(format!("unknown truncation unit `{other}`")),
    }
    Ok(())
}

/// The local wall-clock seconds of the (y..s) parts.
fn dt_local_seconds(p: &DtParts) -> i64 {
    crate::temporal::days_from_civil(p.y, p.mo, p.d) * 86_400
        + p.h as i64 * 3600
        + p.mi as i64 * 60
        + p.s as i64
}

/// The LOCAL time-of-day (nanoseconds since midnight) and offset of a temporal.
fn time_of_day_of(v: &Value) -> Option<(i64, i32)> {
    match v {
        Value::Time {
            nanos,
            offset_seconds,
        } => Some((*nanos, *offset_seconds)),
        Value::LocalTime(nanos) => Some((*nanos, 0)),
        Value::DateTime {
            epoch_seconds,
            nanos,
            offset_seconds,
            ..
        } => {
            let local = epoch_seconds + *offset_seconds as i64;
            Some((
                local.rem_euclid(86_400) * 1_000_000_000 + *nanos as i64,
                *offset_seconds,
            ))
        }
        Value::LocalDateTime {
            epoch_seconds,
            nanos,
        } => Some((
            epoch_seconds.rem_euclid(86_400) * 1_000_000_000 + *nanos as i64,
            0,
        )),
        Value::Date(_) => Some((0, 0)),
        _ => None,
    }
}

/// Truncate a time-of-day (nanos since midnight) to `unit` — date units go to
/// midnight; time units floor within the day.
fn truncate_tod(unit: &str, nanos: i64) -> Result<i64, String> {
    Ok(match unit {
        "millennium" | "century" | "decade" | "year" | "quarter" | "month" | "week" | "day" => 0,
        "hour" => nanos / 3_600_000_000_000 * 3_600_000_000_000,
        "minute" => nanos / 60_000_000_000 * 60_000_000_000,
        "second" => nanos / 1_000_000_000 * 1_000_000_000,
        "millisecond" => nanos / 1_000_000 * 1_000_000,
        "microsecond" => nanos / 1_000 * 1_000,
        other => return Err(format!("unknown truncation unit `{other}`")),
    })
}

const NANOS_PER_DAY: i128 = 86_400 * 1_000_000_000;

/// A temporal decomposed for `duration.between`: whether it carries a date, its
/// local ordinal day, its local wall-clock time-of-day (ns since midnight), and
/// its offset (if any).
struct TParts {
    has_date: bool,
    days: i64,
    tod: i128,
    has_offset: bool,
    offset: i64,
    /// The NAMED zone (a zoned `datetime` only) — lent to a local operand so a
    /// duration ACROSS a DST boundary counts the real elapsed time.
    zone: Option<String>,
}

fn tparts(v: &Value) -> Option<TParts> {
    Some(match v {
        Value::Date(d) => TParts {
            has_date: true,
            days: *d,
            tod: 0,
            has_offset: false,
            offset: 0,
            zone: None,
        },
        Value::LocalDateTime {
            epoch_seconds,
            nanos,
        } => TParts {
            has_date: true,
            days: epoch_seconds.div_euclid(86_400),
            tod: epoch_seconds.rem_euclid(86_400) as i128 * 1_000_000_000 + *nanos as i128,
            has_offset: false,
            offset: 0,
            zone: None,
        },
        Value::DateTime {
            epoch_seconds,
            nanos,
            offset_seconds,
            zone,
        } => {
            let local = epoch_seconds + *offset_seconds as i64;
            TParts {
                has_date: true,
                days: local.div_euclid(86_400),
                tod: local.rem_euclid(86_400) as i128 * 1_000_000_000 + *nanos as i128,
                has_offset: true,
                offset: *offset_seconds as i64,
                zone: zone.clone(),
            }
        }
        Value::LocalTime(ns) => TParts {
            has_date: false,
            days: 0,
            tod: *ns as i128,
            has_offset: false,
            offset: 0,
            zone: None,
        },
        Value::Time {
            nanos,
            offset_seconds,
        } => TParts {
            has_date: false,
            days: 0,
            tod: *nanos as i128,
            has_offset: true,
            offset: *offset_seconds as i64,
            zone: None,
        },
        _ => return None,
    })
}

/// Cross-type zone borrow for `duration.between`: a LOCAL operand (`target`) with
/// no offset takes the OTHER operand's NAMED zone, resolved at the target's own
/// wall clock (borrowing the other's date when the target has none). This makes a
/// duration between a zoned datetime and a local value count the true elapsed
/// seconds across a DST transition.
fn borrow_zone(
    target: &mut TParts,
    other: &TParts,
    zones: Option<&dyn crate::temporal::ZoneProvider>,
) {
    if target.has_offset {
        return;
    }
    let Some(z) = &other.zone else { return };
    let date = if target.has_date {
        target.days
    } else {
        other.days
    };
    let local_secs = date * 86_400 + (target.tod / 1_000_000_000) as i64;
    if let Some((instant, _)) = wall_in_zone(z, local_secs, None, zones) {
        // What is between the wall clock as it is written and its instant: for
        // one the zone skips, the offset before.
        target.offset = local_secs - instant;
        target.has_offset = true;
    }
}

/// The shared frame for a `duration.between`: the date difference is counted only
/// when BOTH sides have a date; the offset is applied to the time-of-day whenever
/// BOTH sides carry one — including a pure time-to-time difference, where the zones
/// still matter (`time('14:30')` vs `time('16:30+0100')` is 1h, not 2h).
fn between_components(a: &TParts, b: &TParts) -> (bool, i128, i128) {
    let use_date = a.has_date && b.has_date;
    let apply_off = a.has_offset && b.has_offset;
    let adj = |t: &TParts| {
        t.tod
            - if apply_off {
                t.offset as i128 * 1_000_000_000
            } else {
                0
            }
    };
    (use_date, adj(a), adj(b))
}

/// `(y, mo, d)` advanced by `months`, the day clamped to the target month length.
fn add_months(y: i64, mo: u32, d: u32, months: i64) -> i64 {
    use crate::temporal::days_from_civil;
    let total = y * 12 + (mo as i64 - 1) + months;
    let ny = total.div_euclid(12);
    let nm = (total.rem_euclid(12) + 1) as u32;
    let first = days_from_civil(ny, nm, 1);
    let next = if nm == 12 {
        days_from_civil(ny + 1, 1, 1)
    } else {
        days_from_civil(ny, nm + 1, 1)
    };
    let mlen = (next - first) as u32;
    days_from_civil(ny, nm, d.min(mlen))
}

/// The raw difference `b - a` in nanoseconds, date folded to 86_400 s/day. Used
/// by `inSeconds`/`inDays`, which express the whole span in one fixed-length
/// unit (months, being variable-length, never appear here).
fn duration_total_ns(a: &TParts, b: &TParts) -> i128 {
    let (use_date, toa, tob) = between_components(a, b);
    let date_ns = if use_date {
        (b.days - a.days) as i128 * NANOS_PER_DAY
    } else {
        0
    };
    date_ns + (tob - toa)
}

/// The full `(months, days, seconds, nanos)` breakdown between two temporals:
/// calendar months first, then whole days, then the sub-day remainder.
fn duration_between(a: &TParts, b: &TParts) -> (i64, i64, i64, i32) {
    use crate::temporal::civil_from_days;
    let (use_date, toa, tob) = between_components(a, b);
    if !use_date {
        let total = tob - toa;
        return (
            0,
            0,
            total.div_euclid(1_000_000_000) as i64,
            total.rem_euclid(1_000_000_000) as i32,
        );
    }
    let (ay, am, ad) = civil_from_days(a.days);
    let (by, bm, bd) = civil_from_days(b.days);
    let mut months = (by - ay) * 12 + (bm as i64 - am as i64);
    let a_rem = (ad as i64, toa);
    let b_rem = (bd as i64, tob);
    if months > 0 && b_rem < a_rem {
        months -= 1;
    } else if months < 0 && b_rem > a_rem {
        months += 1;
    }
    let a2 = add_months(ay, am, ad, months);
    let mut days = b.days - a2;
    let mut time_rem = tob - toa;
    if time_rem < 0 && days > 0 {
        days -= 1;
        time_rem += NANOS_PER_DAY;
    } else if time_rem > 0 && days < 0 {
        days += 1;
        time_rem -= NANOS_PER_DAY;
    }
    (
        months,
        days,
        time_rem.div_euclid(1_000_000_000) as i64,
        time_rem.rem_euclid(1_000_000_000) as i32,
    )
}

// ─── Vector functions ───────────────────────────────────────────────────────
//
// `vector.similarity.cosine` / `vector.similarity.euclidean` (Neo4j 5.11+) and
// Cypher 25's `vector_distance`, `vector_norm` and `vector_dimension_count`.
//
// The rules are read from Neo4j's source rather than its manual, which leaves
// the edge cases unsaid (`CypherFunctions.vectorSimilarity` / `vectorDistance`
// / `vectorNorm` / `vectorDimension`, `Neo4jVectorSimilarityFunction`,
// `GQLVectorDistanceFunction`, `GQLVectorNorm`, `DefaultVectorUtilSupport`):
//
// - a NULL vector argument answers NULL;
// - anything else that is not a usable vector is an ERROR, never a null: a
//   non-list, an empty list, a non-numeric or non-finite element (Neo4j reads
//   a non-number as NaN and refuses the vector as invalid), and two vectors
//   of different dimensions;
// - cosine SIMILARITY also refuses a vector whose l2-norm is zero (or does not
//   fit a float): it has no direction to compare. `vector.similarity.cosine(
//   [0, 0], [1, 0])` raises "Argument a is not a valid vector for this
//   similarity function" in Neo4j; it does not return null.
//
// Neo4j types `vector_distance` / `vector_norm` / `vector_dimension_count` over
// its VECTOR value (a LIST there is a type error). Engram has no VECTOR type
// yet, so a non-empty `LIST<INTEGER | FLOAT>` of finite numbers stands in for
// one: exactly the lists `vector(list, n, FLOAT64)` would accept.

/// The coordinates of a vector argument: a non-empty `LIST<INTEGER | FLOAT>`
/// of finite numbers, widened to f64 (an integer exactly as `toFloat` does).
/// `which` names the argument in the refusal, as Neo4j's message does.
fn vector_coords(name: &str, which: &str, v: &Value) -> Result<Vec<f64>, EvalError> {
    let refuse = |detail: String| EvalError::Function {
        name: name.to_string(),
        detail,
    };
    // A VECTOR is non-empty and finite by construction.
    if let Value::Vector(v) = v {
        return Ok(v.to_f64());
    }
    let Value::List(items) = v else {
        return Err(refuse(format!(
            "`{which}` must be a LIST<INTEGER | FLOAT>, got {}",
            v.type_name()
        )));
    };
    if items.is_empty() {
        return Err(refuse(format!(
            "`{which}` is not a valid vector: it is empty (a vector has at least one dimension)"
        )));
    }
    let mut out = Vec::with_capacity(items.len());
    for (i, item) in items.iter().enumerate() {
        let x = match item {
            Value::Int(n) => *n as f64,
            Value::Float(f) => *f,
            other => {
                return Err(refuse(format!(
                    "`{which}` is not a valid vector: element {i} is {}, not a number",
                    other.type_name()
                )));
            }
        };
        if !x.is_finite() {
            return Err(refuse(format!(
                "`{which}` is not a valid vector: element {i} is {x}, not a finite number"
            )));
        }
        out.push(x);
    }
    Ok(out)
}

/// Refuse two vectors of different dimensions — an error in Neo4j for every
/// function here, never a null or a truncated comparison.
fn same_dimension(name: &str, a: &[f64], b: &[f64]) -> Result<(), EvalError> {
    if a.len() == b.len() {
        return Ok(());
    }
    Err(EvalError::Function {
        name: name.to_string(),
        detail: format!(
            "the vectors must have the same dimension, got {} and {}",
            a.len(),
            b.len()
        ),
    })
}

/// The cosine of the angle between two vectors, in f64.
///
/// THE SAME ARITHMETIC, IN THE SAME ORDER, AS `db.index.vector.queryNodes`'s
/// exact scoring (`Graph::vector_query` in engram-graph): the dot product and
/// both squared norms summed left to right, then `dot / (|a| · |b|)`. Neo4j
/// guarantees its function and its index agree by sharing one implementation
/// ("the same of the latest vector index provider"); here they agree because
/// they are one formula, so an application that merges an exact arm (this
/// function) with an index arm by score compares like with like. Swapping the
/// arguments changes nothing: each product and the norms' product commute.
fn cosine_f64(a: &[f64], b: &[f64]) -> f64 {
    let dot: f64 = a.iter().zip(b).map(|(x, y)| x * y).sum();
    let norm = |v: &[f64]| v.iter().map(|x| x * x).sum::<f64>().sqrt();
    dot / (norm(a) * norm(b))
}

/// Refuse a vector cosine similarity cannot score: one whose l2-norm is zero
/// or overflows. Neo4j's `L2_NORM_COSINE.maybeToValidVector` rejects the same
/// vectors ("have positive and finite l2-norm").
fn cosine_valid(name: &str, which: &str, v: &[f64]) -> Result<(), EvalError> {
    let square: f64 = v.iter().map(|x| x * x).sum();
    if square > 0.0 && square.is_finite() {
        return Ok(());
    }
    Err(EvalError::Function {
        name: name.to_string(),
        detail: format!(
            "`{which}` is not a valid vector for cosine similarity: its l2-norm must be \
             positive and finite (a zero vector has no direction)"
        ),
    })
}

/// A `vector_distance` / `vector_norm` metric — Neo4j's keyword set.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum VectorMetric {
    Euclidean,
    EuclideanSquared,
    Manhattan,
    Cosine,
    Dot,
    Hamming,
}

impl VectorMetric {
    /// Every metric `vector_distance` takes, in Neo4j's order.
    const DISTANCE: [VectorMetric; 6] = [
        VectorMetric::Euclidean,
        VectorMetric::EuclideanSquared,
        VectorMetric::Manhattan,
        VectorMetric::Cosine,
        VectorMetric::Dot,
        VectorMetric::Hamming,
    ];
    /// The two `vector_norm` takes.
    const NORM: [VectorMetric; 2] = [VectorMetric::Euclidean, VectorMetric::Manhattan];

    fn keyword(self) -> &'static str {
        match self {
            VectorMetric::Euclidean => "EUCLIDEAN",
            VectorMetric::EuclideanSquared => "EUCLIDEAN_SQUARED",
            VectorMetric::Manhattan => "MANHATTAN",
            VectorMetric::Cosine => "COSINE",
            VectorMetric::Dot => "DOT",
            VectorMetric::Hamming => "HAMMING",
        }
    }
}

/// Read the metric argument. Cypher 25 writes it as a bare KEYWORD
/// (`vector_distance(a, b, COSINE)`), which Neo4j's parser — and Engram's
/// (`Parser::call_args`) — turns into the string literal `'COSINE'` before
/// anything evaluates, so a string is what reaches this function, matched
/// case-insensitively as the keyword is. An unknown metric, a null or a
/// non-string is refused: Neo4j rejects all three at compile time ("Invalid
/// vector distance metric"), so none of them can quietly answer null here.
/// A `vector()` coordinate type.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VectorCoordinate {
    /// `INTEGER64` (`INT64`, `INTEGER`, `INT`).
    Int64,
    /// `INTEGER32` (`INT32`).
    Int32,
    /// `INTEGER16` (`INT16`).
    Int16,
    /// `INTEGER8` (`INT8`).
    Int8,
    /// `FLOAT64` (`FLOAT`).
    Float64,
    /// `FLOAT32`.
    Float32,
}

impl VectorCoordinate {
    fn keyword(self) -> &'static str {
        match self {
            VectorCoordinate::Int64 => "INTEGER64",
            VectorCoordinate::Int32 => "INTEGER32",
            VectorCoordinate::Int16 => "INTEGER16",
            VectorCoordinate::Int8 => "INTEGER8",
            VectorCoordinate::Float64 => "FLOAT64",
            VectorCoordinate::Float32 => "FLOAT32",
        }
    }
}

/// Checked coordinates (each an INTEGER or FLOAT already in `ty`'s range)
/// held at `ty`'s width.
fn typed_vector(ty: VectorCoordinate, coords: &[Value]) -> crate::VectorValue {
    use crate::VectorValue as V;
    let int = |v: &Value| match v {
        Value::Int(n) => *n,
        _ => 0,
    };
    let float = |v: &Value| match v {
        Value::Float(f) => *f,
        Value::Int(n) => *n as f64,
        _ => 0.0,
    };
    match ty {
        VectorCoordinate::Int8 => V::I8(coords.iter().map(|v| int(v) as i8).collect()),
        VectorCoordinate::Int16 => V::I16(coords.iter().map(|v| int(v) as i16).collect()),
        VectorCoordinate::Int32 => V::I32(coords.iter().map(|v| int(v) as i32).collect()),
        VectorCoordinate::Int64 => V::I64(coords.iter().map(int).collect()),
        VectorCoordinate::Float32 => V::F32(coords.iter().map(|v| float(v) as f32).collect()),
        VectorCoordinate::Float64 => V::F64(coords.iter().map(float).collect()),
    }
}

/// A matrix's rows, decoded, as a list of lists of FLOATs — how one reads
/// out (`engram.matrix.toList`, JSON, a Bolt record).
#[must_use]
pub fn matrix_as_list(m: &crate::MatrixValue) -> Value {
    Value::List(
        m.rows_f32()
            .into_iter()
            .map(|r| Value::List(r.into_iter().map(|x| Value::Float(f64::from(x))).collect::<Vec<_>>().into()))
            .collect::<Vec<_>>()
            .into(),
    )
}

/// The rows of a matrix argument, decoded: a MATRIX, or a non-empty list of
/// rows, each a VECTOR or a numeric list, all one length.
fn matrix_rows(name: &str, which: &str, v: &Value) -> Result<Vec<Vec<f32>>, EvalError> {
    let refuse = |detail: String| EvalError::Function {
        name: name.to_string(),
        detail,
    };
    match v {
        Value::Matrix(m) => Ok(m.rows_f32()),
        Value::List(items) if !items.is_empty() => {
            let mut rows = Vec::with_capacity(items.len());
            for (i, r) in items.iter().enumerate() {
                let row = vector_coords(name, &format!("{which} row {i}"), r)?;
                rows.push(row.into_iter().map(|x| x as f32).collect::<Vec<f32>>());
            }
            if rows.iter().any(|r| r.len() != rows[0].len()) {
                return Err(refuse(format!("`{which}`'s rows are not all one length")));
            }
            Ok(rows)
        }
        other => Err(refuse(format!(
            "`{which}` must be a MATRIX or a non-empty list of vectors, got {}",
            other.type_name()
        ))),
    }
}

/// A sparse argument: a SPARSE value, or its `{term: weight}` map form
/// (terms as non-negative integer strings, BGE-M3's own output shape).
pub fn sparse_arg(v: &Value) -> Result<crate::SparseValue, String> {
    match v {
        Value::Sparse(s) => Ok((**s).clone()),
        Value::Map(m) => {
            let mut pairs = Vec::with_capacity(m.len());
            for (k, w) in m {
                let t: u32 = k
                    .trim()
                    .parse()
                    .map_err(|_| format!("`{k}` is not a term id (a non-negative integer)"))?;
                let w = match w {
                    Value::Int(n) => *n as f64,
                    Value::Float(f) => *f,
                    other => return Err(format!("term {k}'s weight is {}, not a number", other.type_name())),
                };
                pairs.push((t, w));
            }
            crate::SparseValue::from_pairs(pairs)
        }
        other => Err(format!("a sparse value is a SPARSE or a {{term: weight}} map, got {}", other.type_name())),
    }
}

/// The coordinate type an upper-case keyword names, Neo4j's aliases included.
#[must_use]
pub fn vector_coordinate_type(keyword: &str) -> Option<VectorCoordinate> {
    Some(match keyword {
        "INTEGER64" | "INT64" | "INTEGER" | "INT" => VectorCoordinate::Int64,
        "INTEGER32" | "INT32" => VectorCoordinate::Int32,
        "INTEGER16" | "INT16" => VectorCoordinate::Int16,
        "INTEGER8" | "INT8" => VectorCoordinate::Int8,
        "FLOAT64" | "FLOAT" => VectorCoordinate::Float64,
        "FLOAT32" => VectorCoordinate::Float32,
        _ => return None,
    })
}

/// One coordinate as `ty` holds it, or `None` when it cannot be: a null, a
/// non-number, a non-finite float, an integer type given a fraction, or a
/// value out of the type's range.
fn vector_coordinate(ty: VectorCoordinate, x: &Value) -> Option<Value> {
    let int_in = |lo: i64, hi: i64| -> Option<Value> {
        let n = match x {
            Value::Int(n) => *n,
            // A fraction truncates toward zero, as Neo4j coerces a FLOAT
            // into an integer coordinate; out of range is still refused.
            Value::Float(f) if f.is_finite() => {
                let t = f.trunc();
                if t < i64::MIN as f64 || t >= i64::MAX as f64 {
                    return None;
                }
                t as i64
            }
            _ => return None,
        };
        (lo..=hi).contains(&n).then_some(Value::Int(n))
    };
    match ty {
        VectorCoordinate::Int64 => int_in(i64::MIN, i64::MAX),
        VectorCoordinate::Int32 => int_in(i64::from(i32::MIN), i64::from(i32::MAX)),
        VectorCoordinate::Int16 => int_in(i64::from(i16::MIN), i64::from(i16::MAX)),
        VectorCoordinate::Int8 => int_in(i64::from(i8::MIN), i64::from(i8::MAX)),
        VectorCoordinate::Float64 | VectorCoordinate::Float32 => {
            let f = match x {
                Value::Int(n) => *n as f64,
                Value::Float(f) => *f,
                _ => return None,
            };
            if !f.is_finite() {
                return None;
            }
            if ty == VectorCoordinate::Float32 {
                if f.abs() > f64::from(f32::MAX) {
                    return None;
                }
                Some(Value::Float(f64::from(f as f32)))
            } else {
                Some(Value::Float(f))
            }
        }
    }
}

fn vector_metric(
    name: &str,
    v: &Value,
    allowed: &[VectorMetric],
) -> Result<VectorMetric, EvalError> {
    let expected = || {
        allowed
            .iter()
            .map(|m| m.keyword())
            .collect::<Vec<_>>()
            .join(", ")
    };
    let found = match v {
        Value::Str(s) => allowed
            .iter()
            .copied()
            .find(|m| m.keyword().eq_ignore_ascii_case(s)),
        _ => None,
    };
    found.ok_or_else(|| EvalError::Function {
        name: name.to_string(),
        detail: match v {
            Value::Str(s) => format!(
                "invalid vector distance metric `{s}`, expected one of {}",
                expected()
            ),
            other => format!(
                "the vector distance metric must be one of {}, got {}",
                expected(),
                other.type_name()
            ),
        },
    })
}

/// `vector_distance` under `metric`, EXACTLY as Neo4j computes it: every
/// coordinate narrowed to f32 and accumulated left to right in f32
/// (`DefaultVectorUtilSupport`, the only implementation Neo4j's
/// `VectorSupportUtilHolder` provides), square roots and the cosine quotient
/// taken in f64 and narrowed, the result widened back to a FLOAT. That is
/// Neo4j's documented "float32 arithmetic", reproduced to the bit — the
/// manual's published outputs are pinned by the tests.
///
/// A zero vector under COSINE is `0 / 0`: NaN, and `1 - NaN` is NaN. Neo4j
/// returns exactly that (its `assert Float.isFinite` is off in production,
/// and `vector_distance` never calls the metric's `valid`), so this does too.
fn vector_distance_f32(metric: VectorMetric, a: &[f64], b: &[f64]) -> f64 {
    let pairs = || a.iter().zip(b).map(|(x, y)| (*x as f32, *y as f32));
    let d: f32 = match metric {
        VectorMetric::EuclideanSquared | VectorMetric::Euclidean => {
            let mut square = 0.0f32;
            for (x, y) in pairs() {
                let diff = x - y;
                square += diff * diff;
            }
            if metric == VectorMetric::Euclidean {
                f64::from(square).sqrt() as f32
            } else {
                square
            }
        }
        VectorMetric::Manhattan => {
            let mut sum = 0.0f32;
            for (x, y) in pairs() {
                sum += (x - y).abs();
            }
            sum
        }
        VectorMetric::Cosine => {
            let (mut n1, mut n2, mut sum) = (0.0f32, 0.0f32, 0.0f32);
            for (x, y) in pairs() {
                n1 += x * x;
                n2 += y * y;
                sum += x * y;
            }
            1.0 - (f64::from(sum) / f64::from(n1 * n2).sqrt()) as f32
        }
        VectorMetric::Dot => {
            let mut sum = 0.0f32;
            for (x, y) in pairs() {
                sum += x * y;
            }
            -sum
        }
        // The number of dimensions in which the vectors differ, compared as
        // f32 (Neo4j's `floatValue`), returned as a FLOAT like every metric.
        VectorMetric::Hamming => pairs().filter(|(x, y)| x != y).count() as f32,
    };
    f64::from(d)
}

/// `vector_norm` under `metric` (EUCLIDEAN or MANHATTAN): the distance from
/// the origin, in Neo4j's f32 arithmetic exactly as `vector_distance_f32`.
fn vector_norm_f32(metric: VectorMetric, v: &[f64]) -> f64 {
    let coords = || v.iter().map(|x| *x as f32);
    let n: f32 = if metric == VectorMetric::Euclidean {
        let mut square = 0.0f32;
        for x in coords() {
            square += x * x;
        }
        f64::from(square).sqrt() as f32
    } else {
        let mut sum = 0.0f32;
        for x in coords() {
            sum += x.abs();
        }
        sum
    };
    f64::from(n)
}

/// The words of a `LIST<INTEGER>` bit code for `engram.bits.*`. Any other
/// element — a float, a null, a string — is refused by position: a bitwise
/// operation has no meaning for it, and a silently dropped or zeroed element
/// would shift every word after it.
fn bit_words(name: &str, which: &str, items: &[Value]) -> Result<Vec<i64>, EvalError> {
    items
        .iter()
        .enumerate()
        .map(|(i, item)| match item {
            Value::Int(w) => Ok(*w),
            other => Err(EvalError::Function {
                name: name.to_string(),
                detail: format!(
                    "`{which}` must be a LIST<INTEGER>: element {i} is {}",
                    other.type_name()
                ),
            }),
        })
        .collect()
}

/// EVERY BUILT-IN'S ANSWER PASSES HERE. A temporal a function built, from
/// text, from a map or from another temporal, is held to the bounds a
/// calendar and a clock have (`temporal::check`, ledger L-2271): the bounds
/// the Bolt decoder holds a client's structure to, so no constructor hands
/// out a value the wire would refuse.
/// ONE CALL OF A BUILT-IN, HELD TO THE LIST RULE (ledger L-2367): the one way an evaluator reaches the function
/// registry, the per-row one ([`eval_inner`]) and the column-at-a-time one ([`apply_scalar_fn`]) alike.
///
/// What it builds is charged to the running evaluation and told to the statement's memory meter:
/// [`charge_before_building`] for a built-in whose result can be many times what it is handed, before it builds
/// anything, and otherwise what it returns new, as it returns. A function given a nested value may hand back one
/// nested deeper (see [`MAX_VALUE_DEPTH`]), so that result is held to the depth too. One given only scalars builds,
/// at the most, a list of them. The JSON functions, which parse a string into a value of any depth, measure their
/// depth themselves (`json_refused`).
///
/// The columnar evaluator once called the registry past all of this, and `MATCH (n) WHERE size(range(1, 1000000)) > 0`
/// built a million values a row under a 10,000-value allowance. So the registry itself, [`call_function_uncharged`],
/// is private to this module and reached from nowhere else but here, [`is_known_function`]'s probe and the element
/// conversions of `toFloatList()` and `toIntegerList()`, each of which builds one scalar. The hygiene gate holds
/// that list.
fn call_charged(
    name: &str,
    vals: Vec<Value>,
    now_ms: Option<i64>,
    zones: Option<&dyn crate::temporal::ZoneProvider>,
) -> Result<Value, EvalError> {
    let wraps = vals.iter().any(nests);
    // CHARGED BEFORE IT IS BUILT, ITS ADVANCE TOLD BEFORE ITS CHARGE (ledger
    // L-2622): a reading between them finds the list not made yet and counts
    // it so. Taken back as `_building` drops, built or failed.
    let before = charge_before_building(name, &vals);
    let _building = Building::tell(before.map_or(0, |(n, _)| n));
    if let Some((n, what)) = before {
        charge_list(n, || what(name, n))?;
    }
    let out = call_function_uncharged(name, vals, now_ms, zones)?;
    if before.is_none() {
        // A list or a string a function returns new is charged as it returns.
        let built = match &out {
            Value::Str(s) => s.len() / STRING_BYTES_PER_VALUE,
            other => built_new(other),
        };
        charge_list(built, || format!("{name}()"))?;
    }
    // A list SHARED with something else was handed through, not built: it is a value already admitted, and
    // measuring it again on every call would make `coalesce(big, [])` cost its length.
    let handed_through = matches!(&out, Value::List(l) if std::sync::Arc::strong_count(l) > 1);
    if wraps && !handed_through {
        return shallow(out, name);
    }
    Ok(out)
}

/// What a built-in charged before it builds would build ([`charge_before_building`]): its values, and the words
/// its refusal names it by.
type BuildCharge = (usize, fn(&str, usize) -> String);

/// What a built-in whose result can be many times what it is handed would build, to be charged BEFORE it builds it
/// (ledger L-2367): its values, and the words its refusal names it by; `None` for any other call. The post-charge
/// of what a call returns bounds what is kept, not what is built: a call refused only once it returns has already
/// built it. [`call_charged`] charges it, its advance told first ([`Building`], ledger L-2622): `range`, `split`
/// and `replace` step the advance down as they fill; `engram.matrix.toList` and the JSON functions hold it whole
/// until they return; a vector's values, at most 1,024 (`Vector::MAX_DIM`), are under what an advance is told for.
///
/// - `range(start, end[, step])`: its length, from its bounds, read as `range()` reads them ([`integer_argument`]).
///   Unbounded from three integers.
/// - `split(s, sep)`, `sep` one separator or a list of them: its pieces, counted without building one. Up to one a
///   character of `s`.
/// - `replace(s, from, to)`: its result's bytes, from the matches counted without building it. Up to `s`'s length
///   times `to`'s.
/// - `engram.matrix.toList(m)`: its rows and their values. A matrix holds four bytes a value, a list a value.
/// - `toFloatList(v)` and `toIntegerList(v)` of a VECTOR: its values, for the same reason.
/// - `apoc.convert.fromJsonList(s)` and `fromJsonMap(s)`: the values of every array the text spells, at every depth,
///   counted without parsing it. Two bytes of text a value.
/// - The other `apoc.*` functions that build a list or a map: what [`crate::apoc::builds`] says, at the most.
///
/// Only when the arguments are ones the call builds from: a malformed call is refused for what is wrong with it,
/// and a size is never judged for a list no call would build (the review of rev 276). Every other built-in returns
/// no more than about what it is handed, and is charged as it returns ([`call_charged`]).
fn charge_before_building(name: &str, vals: &[Value]) -> Option<BuildCharge> {
    let (n, what): BuildCharge = match (name, vals) {
        ("range", _) => {
            // Its arguments as `range()` itself reads them (`integer_argument`, ledger L-2365): a Float bound or step
            // is charged for the list it truncates to, so no Float reaches `range()` uncharged.
            let ints: Option<Vec<i64>> = vals.iter().map(integer_argument).collect();
            let step = match ints.as_deref() {
                Some([_, _]) => 1i128,
                Some([_, _, s]) if *s != 0 => i128::from(*s),
                _ => return None,
            };
            let Some([start, end, ..]) = ints.as_deref() else {
                return None;
            };
            let (start, end) = (i128::from(*start), i128::from(*end));
            let len = if (step > 0 && end < start) || (step < 0 && end > start) {
                0
            } else {
                (end - start) / step + 1
            };
            (usize::try_from(len).unwrap_or(usize::MAX), |_, n| format!("range() of {n} values"))
        }
        ("split", [Value::Str(s), Value::Str(sep)]) => {
            (crate::split_text::pieces(s, sep).count(), |_, n| format!("split() of {n} values"))
        }
        // At any of a list, counted by the look that builds them. One that is
        // stopped here is stopped again as it builds, and says so.
        ("split", [Value::Str(s), Value::List(at)]) if !s.is_empty() => {
            let at = separators_of(name, at).ok().flatten()?;
            (crate::split_text::count_between_any(s, &at)?, |_, n| format!("split() of {n} values"))
        }
        ("replace", [Value::Str(s), Value::Str(from), Value::Str(to)]) => (
            replaced_len(s, from, to) / STRING_BYTES_PER_VALUE,
            |_, n| format!("replace() of a string of {n} values"),
        ),
        ("engram.matrix.tolist", [Value::Matrix(m)]) => (
            m.rows.saturating_mul(m.dim).saturating_add(m.rows),
            |_, n| format!("engram.matrix.toList() of {n} values"),
        ),
        ("tofloatlist" | "tointegerlist", [Value::Vector(v)]) => (v.len(), |name, n| format!("{name}() of {n} values")),
        ("apoc.convert.fromjsonlist" | "apoc.convert.fromjsonmap", [Value::Str(s)]) => {
            (json::array_values(s), |name, n| format!("{name}() of {n} values"))
        }
        ("normalize" | crate::unicode::NORMALIZED_TEST, [Value::Str(s), form @ ..]) => (
            crate::unicode::builds(normal_form(name, form).ok()?, s.len()) / STRING_BYTES_PER_VALUE,
            |name, n| match name {
                "normalize" => format!("normalize() of a string of up to {n} values"),
                _ => format!("IS NORMALIZED of a string of up to {n} values"),
            },
        ),
        _ if name.starts_with("apoc.") || name == crate::apoc::graph::ONLY => (crate::apoc::builds(name, vals)?, |name, n| format!("{name}() of {n} values")),
        _ => return None,
    };
    Some((n, what))
}

/// The separators a list gives `split()`, in its order: `None` where one is null, which the answer is then. Looked
/// at from the first on, so what comes first of a null and an item that is no string decides.
fn separators_of<'v>(name: &str, items: &'v [Value]) -> Result<Option<Vec<&'v str>>, EvalError> {
    let mut out = Vec::with_capacity(items.len());
    for item in items {
        match item {
            Value::Null => return Ok(None),
            Value::Str(s) => out.push(s.as_str()),
            other => return Err(wrong_argument(name, "separators must be strings", other.type_name())),
        }
    }
    Ok(Some(out))
}

/// The normal form a call of `name` asks for by what stands after its text: NFC where nothing does.
fn normal_form(name: &str, after: &[Value]) -> Result<crate::unicode::Form, EvalError> {
    match after {
        [] => Some(crate::unicode::Form::Nfc),
        [Value::Str(word)] => crate::unicode::Form::of(word),
        [other] if !matches!(other, Value::Null) => {
            return Err(wrong_argument(name, "form must be a string", other.type_name()));
        }
        _ => None,
    }
    .ok_or_else(|| EvalError::Function {
        name: name.to_string(),
        detail: "takes a string and one of the forms NFC, NFD, NFKC and NFKD".into(),
    })
}

/// The length in bytes of `s.replace(from, to)`, from the matches counted, without building it. An empty `from`
/// matches before every character and at the end, as Rust's `str::replace` and Java's `String.replace` both take it.
fn replaced_len(s: &str, from: &str, to: &str) -> usize {
    let matches = if from.is_empty() {
        s.chars().count().saturating_add(1)
    } else {
        s.matches(from).count()
    };
    s.len()
        .saturating_sub(matches.saturating_mul(from.len()))
        .saturating_add(matches.saturating_mul(to.len()))
}

/// `s` with every match of `from` replaced by `to`, as `str::replace` gives it, built in ONE buffer of its length
/// ([`replaced_len`], what it was charged for before it was built) (ledger L-2622): `str::replace` grows its string
/// as it goes, and at its last doubling its old buffer stands beside the new one. The same matches as `str::replace`
/// walks, left to right and never overlapping; an empty `from` matches before every character and at the end. A
/// length the allocator cannot give is the share's refusal, never an abort.
fn replaced(s: &str, from: &str, to: &str) -> Result<String, EvalError> {
    let len = replaced_len(s, from, to);
    let mut out = String::new();
    out.try_reserve_exact(len).map_err(|_| EvalError::StatementMemory {
        held_mb: (len as u64).div_ceil(1024 * 1024),
    })?;
    let mut last = 0;
    let mut told_at = 0;
    for (start, hit) in s.match_indices(from) {
        out.push_str(&s[last..start]);
        out.push_str(to);
        last = start + hit.len();
        if out.len() - told_at >= REPLACE_TELLS_EVERY {
            told_at = out.len();
            building_left((len - told_at) / STRING_BYTES_PER_VALUE);
        }
    }
    out.push_str(&s[last..]);
    Ok(out)
}

/// The bytes of a string `replace` builds between two steps of its advance
/// (ledger L-2622, [`building_left`]).
const REPLACE_TELLS_EVERY: usize = 256 * 1024;

/// The function registry, UNCHARGED: what a built-in answers, and nothing charged for what it builds. Reached only
/// through [`call_charged`] (and the three uses it names, each of which builds one scalar).
fn call_function_uncharged(
    name: &str,
    args: Vec<Value>,
    now_ms: Option<i64>,
    zones: Option<&dyn crate::temporal::ZoneProvider>,
) -> Result<Value, EvalError> {
    let mut out = call_function_unheld(name, args, now_ms, zones)?;
    // A zone's id is held in the table's spelling, however it was written
    // (`zone_spelling`): `[europe/paris]` is the zone `Europe/Paris`.
    if let Value::DateTime { zone: Some(id), .. } = &mut out {
        match zone_spelling(id) {
            Some(spelled) if spelled != id.as_str() => *id = spelled.to_string(),
            _ => {}
        }
    }
    match crate::temporal::check(&out) {
        Ok(()) => Ok(out),
        Err(e) => Err(EvalError::Function {
            name: name.to_string(),
            detail: format!("answered a value out of a temporal's bounds: its {e}"),
        }),
    }
}

fn call_function_unheld(
    name: &str,
    mut args: Vec<Value>,
    now_ms: Option<i64>,
    zones: Option<&dyn crate::temporal::ZoneProvider>,
) -> Result<Value, EvalError> {
    if let Some(Value::Peer { ns, value, .. }) = args.first() {
        if let Some(own) = crate::made_up::call(name, *ns, value)? {
            return Ok(own);
        }
        match name {
            // Data the value carries whole.
            "keys" | "labels" | "type" | "properties" => {
                let inner = (**value).clone();
                args[0] = inner;
            }
            "elementid" => return Ok(Value::Str(peer_element_id(*ns, value))),
            // Each would need the other namespace's graph, or answer with an
            // id that names something else in this one.
            "id" | "startnode" | "endnode" => {
                return Err(EvalError::Function {
                    name: name.to_string(),
                    detail: format!(
                        "takes an entity of this namespace; this one was read from namespace {ns}, \
                         where its id means something else here (use elementId())"
                    ),
                });
            }
            _ => {}
        }
    }
    match name {
        // A long arithmetic chain, which the parser builds flat rather than
        // as a tree a level deep per operator (`Parser::fold`).
        crate::stack::FOLD_FN => fold_values(args),
        crate::stack::CONCAT_FN => concat_values(args),
        // coalesce is the OTHER operator that looks at null.
        "coalesce" => Ok(args
            .into_iter()
            .find(|v| !matches!(v, Value::Null))
            .unwrap_or(Value::Null)),
        // `nullIf(a, b)`: null where `a = b` is true, else `a`. The parser
        // writes a call of two arguments as `CASE WHEN a = b THEN null ELSE
        // a END` (ledger L-2644), so a call reaches here with another number
        // of arguments, which it refuses, or built by another hand.
        "nullif" => {
            arity(name, &args, 2)?;
            Ok(if args[0].eq3(&args[1]) == Truth::True {
                Value::Null
            } else {
                args.swap_remove(0)
            })
        }
        "size" => {
            arity(name, &args, 1)?;
            match &args[0] {
                Value::Null => Ok(Value::Null),
                Value::Str(s) => Ok(Value::Int(s.chars().count() as i64)),
                Value::List(l) => Ok(Value::Int(l.len() as i64)),
                other => Err(wrong_kind(name, "takes a string or list", other.type_name())),
            }
        }
        "length" => {
            arity(name, &args, 1)?;
            match &args[0] {
                Value::Null => Ok(Value::Null),
                // A PATH is a trail `[node, rel, node, …]`; its length is the
                // number of RELATIONSHIPS it contains (LDBC IC1/IC13's
                // `length(shortestPath(...))`), not its element count (`size`).
                // A list is no path, not one of relationships either: every road
                // that finds a path binds a `Value::Path`.
                Value::Path(l) => Ok(Value::Int(
                    l.iter().filter(|v| matches!(v, Value::Rel { .. })).count() as i64,
                )),
                other => Err(wrong_kind(name, "takes a path", other.type_name())),
            }
        }
        "nodes" | "relationships" => {
            arity(name, &args, 1)?;
            match &args[0] {
                Value::Null => Ok(Value::Null),
                // A PATH is a trail `[node, rel, node, …]`; `nodes` returns its
                // nodes in order, `relationships` its relationships.
                Value::Path(l) => {
                    let want_node = name == "nodes";
                    Ok(Value::List(
                        l.iter()
                            .filter(|v| match v {
                                Value::Node { .. } => want_node,
                                Value::Rel { .. } => !want_node,
                                _ => false,
                            })
                            .cloned()
                            .collect::<Vec<_>>()
                            .into(),
                    ))
                }
                other => Err(wrong_kind(name, "takes a path", other.type_name())),
            }
        }
        "head" | "last" => {
            arity(name, &args, 1)?;
            match &args[0] {
                Value::Null => Ok(Value::Null),
                Value::List(l) => Ok(match (name, l.first(), l.last()) {
                    ("head", Some(v), _) | ("last", _, Some(v)) => v.clone(),
                    _ => Value::Null,
                }),
                other => Err(wrong_kind(name, "takes a list", other.type_name())),
            }
        }
        "reverse" => {
            arity(name, &args, 1)?;
            match args.pop().expect("arity") {
                Value::Null => Ok(Value::Null),
                Value::List(mut l) => {
                    std::sync::Arc::make_mut(&mut l).reverse();
                    Ok(Value::List(l))
                }
                Value::Str(s) => Ok(Value::Str(s.chars().rev().collect())),
                other => Err(wrong_kind(name, "takes a list or string", other.type_name())),
            }
        }
        "abs" => {
            arity(name, &args, 1)?;
            match args[0] {
                Value::Null => Ok(Value::Null),
                Value::Int(i) => i
                    .checked_abs()
                    .map(Value::Int)
                    .ok_or(EvalError::Overflow("abs")),
                Value::Float(f) => Ok(Value::Float(f.abs())),
                ref other => Err(wrong_kind(name, "takes a number", other.type_name())),
            }
        }
        // ── math: unary, → float ──────────────────────────────────────────
        "round" if args.len() > 1 => round_to(&args),
        "isnan" => {
            arity(name, &args, 1)?;
            match &args[0] {
                Value::Null => Ok(Value::Null),
                Value::Int(_) => Ok(Value::Bool(false)),
                Value::Float(f) => Ok(Value::Bool(f.is_nan())),
                other => Err(wrong_kind(name, "takes a number", other.type_name())),
            }
        }
        "ceil" | "floor" | "round" | "sqrt" | "sin" | "cos" | "tan" | "asin" | "acos" | "atan"
        | "sinh" | "cosh" | "tanh" | "coth" | "cot" | "exp" | "log" | "log10" | "degrees" | "radians" | "haversin" => {
            arity(name, &args, 1)?;
            let x = match &args[0] {
                Value::Null => return Ok(Value::Null),
                Value::Int(i) => *i as f64,
                Value::Float(f) => *f,
                other => {
                    return Err(wrong_kind(name, "takes a number", other.type_name()));
                }
            };
            let y = match name {
                "ceil" => x.ceil(),
                "floor" => x.floor(),
                // A tie goes up, `round(-1.5)` to -1.0 and `round(1.5)` to 2.0, as
                // Neo4j's goes where no mode is named. Every number from 2^52
                // on is whole, and is its own floor. `+ 0.0` leaves no -0.0.
                "round" => {
                    let down = x.floor();
                    (if x - down >= 0.5 { down + 1.0 } else { down }) + 0.0
                }
                "sinh" => x.sinh(),
                "cosh" => x.cosh(),
                "tanh" => x.tanh(),
                // NaN at 0, as Neo4j's.
                "coth" if x == 0.0 => f64::NAN,
                "coth" => 1.0 / x.tanh(),
                "sqrt" => x.sqrt(),
                "sin" => x.sin(),
                "cos" => x.cos(),
                "tan" => x.tan(),
                "asin" => x.asin(),
                "acos" => x.acos(),
                "atan" => x.atan(),
                "cot" => 1.0 / x.tan(),
                "exp" => x.exp(),
                "log" => x.ln(),
                "log10" => x.log10(),
                "degrees" => x.to_degrees(),
                "radians" => x.to_radians(),
                "haversin" => (1.0 - x.cos()) / 2.0,
                _ => unreachable!(),
            };
            Ok(Value::Float(y))
        }
        "sign" => {
            arity(name, &args, 1)?;
            match &args[0] {
                Value::Null => Ok(Value::Null),
                Value::Int(i) => Ok(Value::Int(i.signum())),
                Value::Float(f) => Ok(Value::Int(if *f > 0.0 {
                    1
                } else if *f < 0.0 {
                    -1
                } else {
                    0
                })),
                other => Err(wrong_kind(name, "takes a number", other.type_name())),
            }
        }
        "atan2" => {
            arity(name, &args, 2)?;
            let num = |v: &Value| match v {
                Value::Int(i) => Some(*i as f64),
                Value::Float(f) => Some(*f),
                _ => None,
            };
            match (&args[0], &args[1]) {
                (Value::Null, _) | (_, Value::Null) => Ok(Value::Null),
                (a, b) => match (num(a), num(b)) {
                    (Some(y), Some(x)) => Ok(Value::Float(y.atan2(x))),
                    _ => Err(wrong_kind(name, "takes two numbers", format!("{}, {}", a.type_name(), b.type_name()))),
                },
            }
        }
        "e" => {
            arity(name, &args, 0)?;
            Ok(Value::Float(std::f64::consts::E))
        }
        "pi" => {
            arity(name, &args, 0)?;
            Ok(Value::Float(std::f64::consts::PI))
        }
        "rand" => {
            arity(name, &args, 0)?;
            Ok(Value::Float(next_rand()))
        }
        "randomuuid" => {
            arity(name, &args, 0)?;
            random_uuid().map(Value::Str).map_err(|e| EvalError::Function {
                name: name.to_string(),
                detail: format!("the operating system's random source failed: {e}"),
            })
        }
        // ── string ────────────────────────────────────────────────────────
        "left" | "right" => {
            arity(name, &args, 2)?;
            let refused = || EvalError::Function {
                name: name.to_string(),
                detail: "takes (string, non-negative integer)".to_string(),
            };
            match (&args[0], &args[1]) {
                (Value::Null, _) | (_, Value::Null) => Ok(Value::Null),
                (other, _) if !matches!(other, Value::Str(_)) => Err(EvalError::Type {
                    what: format!("{name}(), which takes (string, non-negative integer)"),
                    got: other.type_name().to_string(),
                }),
                // The length as Neo4j's run time takes it (`integer_argument`, ledger L-2365): a Float truncated, and
                // held to no range but its sign, so `left(s, 1e300)` is the whole string.
                (Value::Str(s), n) => match integer_argument(n) {
                    Some(n) if n >= 0 => {
                        let chars: Vec<char> = s.chars().collect();
                        let n = usize::try_from(n).unwrap_or(usize::MAX).min(chars.len());
                        let out: String = if name == "left" {
                            chars[..n].iter().collect()
                        } else {
                            chars[chars.len() - n..].iter().collect()
                        };
                        Ok(Value::Str(out))
                    }
                    Some(_) => Err(refused()),
                    None => Err(wrong_kind(name, "takes (string, non-negative integer)", n.type_name())),
                },
                _ => Err(refused()),
            }
        }
        "substring" => {
            if args.len() != 2 && args.len() != 3 {
                return Err(EvalError::Function {
                    name: name.to_string(),
                    detail: "takes (string, start[, length])".to_string(),
                });
            }
            let s = match &args[0] {
                Value::Null => return Ok(Value::Null),
                Value::Str(s) => s,
                other => {
                    return Err(EvalError::Type {
                        what: format!("{name}(), which takes a string"),
                        got: other.type_name().to_string(),
                    });
                }
            };
            let chars: Vec<char> = s.chars().collect();
            // The start and the length as Neo4j's run time takes them (`integer_argument`, ledger L-2365): a Float
            // truncated, then held to a 32-bit integer, as Neo4j holds both, and to its sign.
            let position = |v: &Value, what: &str| -> Result<Option<usize>, EvalError> {
                if matches!(v, Value::Null) {
                    return Ok(None);
                }
                match integer_argument(v) {
                    Some(i) if !within_a_32_bit_integer(i) => Err(EvalError::Function {
                        name: name.to_string(),
                        detail: format!(
                            "{what} must be an integer between {} and {}, got {i}",
                            i32::MIN,
                            i32::MAX
                        ),
                    }),
                    Some(i) if i >= 0 => Ok(Some(usize::try_from(i).unwrap_or(usize::MAX))),
                    Some(_) => Err(EvalError::Function {
                        name: name.to_string(),
                        detail: format!("{what} must be a non-negative integer"),
                    }),
                    None => {
                        Err(wrong_argument(name, &format!("{what} must be a non-negative integer"), v.type_name()))
                    }
                }
            };
            let Some(start) = position(&args[1], "start")? else {
                return Ok(Value::Null);
            };
            let start = start.min(chars.len());
            let end = if args.len() == 3 {
                let Some(length) = position(&args[2], "length")? else {
                    return Ok(Value::Null);
                };
                start.saturating_add(length).min(chars.len())
            } else {
                chars.len()
            };
            Ok(Value::Str(chars[start..end].iter().collect()))
        }
        "char_length" | "character_length" => {
            arity(name, &args, 1)?;
            match &args[0] {
                Value::Null => Ok(Value::Null),
                Value::Str(s) => Ok(Value::Int(s.chars().count() as i64)),
                other => Err(wrong_kind(name, "takes a string", other.type_name())),
            }
        }
        // Of a set of characters, given as a string, any of which is trimmed.
        "btrim" | "ltrim" | "rtrim" if args.len() == 2 => match (&args[0], &args[1]) {
            (Value::Null, _) | (_, Value::Null) => Ok(Value::Null),
            (Value::Str(s), Value::Str(set)) => {
                let one_of = |c: char| set.contains(c);
                Ok(Value::Str(
                    match name {
                        "ltrim" => s.trim_start_matches(one_of),
                        "rtrim" => s.trim_end_matches(one_of),
                        _ => s.trim_matches(one_of),
                    }
                    .to_string(),
                ))
            }
            (a, b) => {
                Err(wrong_kind(name, "takes two strings", format!("{} and {}", a.type_name(), b.type_name())))
            }
        },
        // `trim(LEADING 'x' FROM s)`: exactly one character.
        crate::stack::TRIM_FN => {
            arity(name, &args, 3)?;
            let refused = |detail: String| {
                Err(EvalError::Function {
                    name: "trim".to_string(),
                    detail,
                })
            };
            match (&args[0], &args[1], &args[2]) {
                (_, Value::Null, _) | (_, _, Value::Null) => Ok(Value::Null),
                (Value::Str(side), Value::Str(c), Value::Str(s)) => {
                    let mut chars = c.chars();
                    let (Some(c), None) = (chars.next(), chars.next()) else {
                        return refused("takes one character to trim".to_string());
                    };
                    Ok(Value::Str(
                        match side.as_str() {
                            "LEADING" => s.trim_start_matches(c),
                            "TRAILING" => s.trim_end_matches(c),
                            _ => s.trim_matches(c),
                        }
                        .to_string(),
                    ))
                }
                (_, c, s) => {
                    Err(wrong_kind("trim", "takes strings", format!("{} and {}", c.type_name(), s.type_name())))
                }
            }
        }
        "ltrim" | "rtrim" => {
            arity(name, &args, 1)?;
            match &args[0] {
                Value::Null => Ok(Value::Null),
                Value::Str(s) => Ok(Value::Str(
                    if name == "ltrim" {
                        s.trim_start()
                    } else {
                        s.trim_end()
                    }
                    .to_string(),
                )),
                other => Err(wrong_kind(name, "takes a string", other.type_name())),
            }
        }
        "replace" => {
            arity(name, &args, 3)?;
            match (&args[0], &args[1], &args[2]) {
                (Value::Null, _, _) | (_, Value::Null, _) | (_, _, Value::Null) => Ok(Value::Null),
                (Value::Str(s), Value::Str(from), Value::Str(to)) => Ok(Value::Str(replaced(s, from, to)?)),
                (a, b, c) => Err(wrong_kind(
                    name,
                    "takes three strings",
                    format!("{}, {}, {}", a.type_name(), b.type_name(), c.type_name()),
                )),
            }
        }
        // ── scalar conversions + list ─────────────────────────────────────
        "toboolean" | "tobooleanornull" => {
            arity(name, &args, 1)?;
            let or_null = name.ends_with("ornull");
            match &args[0] {
                Value::Null => Ok(Value::Null),
                Value::Bool(b) => Ok(Value::Bool(*b)),
                // 0 is false and every other whole number true. A float is not taken.
                Value::Int(i) => Ok(Value::Bool(*i != 0)),
                Value::Str(s) => Ok(match s.trim().to_lowercase().as_str() {
                    "true" => Value::Bool(true),
                    "false" => Value::Bool(false),
                    _ => Value::Null,
                }),
                _ if or_null => Ok(Value::Null),
                other => Err(wrong_kind(name, "takes a boolean, string or integer", other.type_name())),
            }
        }
        "tointegerornull" => {
            arity(name, &args, 1)?;
            Ok(match &args[0] {
                Value::Int(i) => Value::Int(*i),
                Value::Float(f) => Value::Int(*f as i64),
                Value::Str(s) => s
                    .trim()
                    .parse::<i64>()
                    .map(Value::Int)
                    .unwrap_or(Value::Null),
                _ => Value::Null,
            })
        }
        "tofloatornull" => {
            arity(name, &args, 1)?;
            Ok(match &args[0] {
                Value::Int(i) => Value::Float(*i as f64),
                Value::Float(f) => Value::Float(*f),
                Value::Str(s) => s
                    .trim()
                    .parse::<f64>()
                    .map(Value::Float)
                    .unwrap_or(Value::Null),
                _ => Value::Null,
            })
        }
        "tostringornull" => {
            arity(name, &args, 1)?;
            Ok(match &args[0] {
                Value::Null => Value::Null,
                Value::Str(s) => Value::Str(s.clone()),
                Value::Int(i) => Value::Str(i.to_string()),
                Value::Float(f) => Value::Str(crate::float_text(*f)),
                Value::Bool(b) => Value::Str(b.to_string()),
                // A temporal has a text, as it has for `toString` (ledger
                // L-2260): null is for what no text is written of.
                t @ (Value::Date(_)
                | Value::Time { .. }
                | Value::LocalTime(_)
                | Value::DateTime { .. }
                | Value::LocalDateTime { .. }
                | Value::Duration { .. }) => Value::Str(crate::temporal_text(t)),
                Value::Point(p) => Value::Str(p.render()),
                _ => Value::Null,
            })
        }
        "tail" => {
            arity(name, &args, 1)?;
            match &args[0] {
                Value::Null => Ok(Value::Null),
                Value::List(xs) => Ok(Value::List(
                    xs.iter().skip(1).cloned().collect::<Vec<_>>().into(),
                )),
                other => Err(wrong_kind(name, "takes a list", other.type_name())),
            }
        }
        // Neo4j's name for the argument's type (ledger L-2220).
        "valuetype" => {
            arity(name, &args, 1)?;
            Ok(Value::Str(value_type(&args[0])))
        }
        // A type predicate, `x IS :: T` (ledger L-2359): the parser leaves the
        // value and the type's canonical text.
        crate::types::TYPE_PREDICATE => {
            arity(name, &args, 2)?;
            let Value::Str(text) = &args[1] else {
                return Err(EvalError::Function {
                    name: name.to_string(),
                    detail: "the type is given as its text".into(),
                });
            };
            let spec = crate::types::TypeSpec::from_text(text).map_err(|detail| EvalError::Function {
                name: name.to_string(),
                detail,
            })?;
            Ok(Value::Bool(spec.admits(&args[0])))
        }
        "isempty" => {
            arity(name, &args, 1)?;
            match &args[0] {
                Value::Null => Ok(Value::Null),
                Value::List(xs) => Ok(Value::Bool(xs.is_empty())),
                Value::Str(s) => Ok(Value::Bool(s.is_empty())),
                Value::Map(m) => Ok(Value::Bool(m.is_empty())),
                other => Err(wrong_kind(name, "takes a list, string or map", other.type_name())),
            }
        }
        "datetime.fromepoch" => {
            if args.len() != 2 {
                return Err(EvalError::Function {
                    name: name.to_string(),
                    detail: "takes (seconds, nanoseconds)".to_string(),
                });
            }
            if args.iter().any(|a| matches!(a, Value::Null)) {
                return Ok(Value::Null);
            }
            let (Value::Int(secs), Value::Int(ns)) = (&args[0], &args[1]) else {
                return Err(EvalError::Function {
                    name: name.to_string(),
                    detail: "seconds and nanoseconds must be integers".to_string(),
                });
            };
            let total = secs * 1_000_000_000 + ns;
            Ok(Value::DateTime {
                epoch_seconds: total.div_euclid(1_000_000_000),
                nanos: total.rem_euclid(1_000_000_000) as u32,
                offset_seconds: 0,
                zone: None,
            })
        }
        "datetime.fromepochmillis" => {
            if args.len() != 1 {
                return Err(EvalError::Function {
                    name: name.to_string(),
                    detail: "takes (milliseconds)".to_string(),
                });
            }
            if matches!(args[0], Value::Null) {
                return Ok(Value::Null);
            }
            let Value::Int(ms) = &args[0] else {
                return Err(EvalError::Function {
                    name: name.to_string(),
                    detail: "milliseconds must be an integer".to_string(),
                });
            };
            Ok(Value::DateTime {
                epoch_seconds: ms.div_euclid(1000),
                nanos: (ms.rem_euclid(1000) * 1_000_000) as u32,
                offset_seconds: 0,
                zone: None,
            })
        }
        "date.truncate" => {
            if args.len() != 2 && args.len() != 3 {
                return Err(EvalError::Function {
                    name: name.to_string(),
                    detail: "takes (unit, temporal[, map])".to_string(),
                });
            }
            if matches!(args[1], Value::Null) {
                return Ok(Value::Null);
            }
            let unit = match &args[0] {
                Value::Str(s) => s.to_lowercase(),
                other => {
                    return Err(wrong_argument(name, "unit must be a string", other.type_name()));
                }
            };
            let Some((mut y, mut mo, mut d)) = local_date_of(&args[1]) else {
                return Err(EvalError::Function {
                    name: name.to_string(),
                    detail: format!("cannot truncate a {} to a date", args[1].type_name()),
                });
            };
            match unit.as_str() {
                "millennium" => {
                    y = y.div_euclid(1000) * 1000;
                    mo = 1;
                    d = 1;
                }
                "century" => {
                    y = y.div_euclid(100) * 100;
                    mo = 1;
                    d = 1;
                }
                "decade" => {
                    y = y.div_euclid(10) * 10;
                    mo = 1;
                    d = 1;
                }
                "year" => {
                    mo = 1;
                    d = 1;
                }
                "quarter" => {
                    mo = ((mo - 1) / 3) * 3 + 1;
                    d = 1;
                }
                "month" => d = 1,
                "week" => {
                    // Monday of the ISO week. 1970-01-01 is a Thursday, so
                    // `(days + 3) mod 7` gives the day index with Monday = 0.
                    let days = crate::temporal::days_from_civil(y, mo, d);
                    let dow = (days + 3).rem_euclid(7);
                    let (yy, mm, dd) = crate::temporal::civil_from_days(days - dow);
                    y = yy;
                    mo = mm;
                    d = dd;
                }
                "weekyear" => {
                    let (yy, mm, dd) =
                        crate::temporal::civil_from_days(iso_weekyear_start(y, mo, d));
                    y = yy;
                    mo = mm;
                    d = dd;
                }
                "day" => {}
                other => {
                    return Err(EvalError::Function {
                        name: name.to_string(),
                        detail: format!("unknown truncation unit `{other}`"),
                    });
                }
            }
            let truncated = crate::temporal::days_from_civil(y, mo, d);
            // The override map replaces components after truncation — the same
            // selector-group grammar as construction, over the truncated base.
            match args.get(2) {
                Some(Value::Null) => Ok(Value::Null),
                Some(Value::Map(m)) => {
                    let mut merged = m.clone();
                    merged.insert("date".to_string(), Value::Date(truncated));
                    temporal_map_construct("date", &merged, zones, false)
                }
                _ => Ok(Value::Date(truncated)),
            }
        }
        "datetime.truncate" | "localdatetime.truncate" => {
            if args.len() != 2 && args.len() != 3 {
                return Err(EvalError::Function {
                    name: name.to_string(),
                    detail: "takes (unit, temporal[, map])".to_string(),
                });
            }
            if matches!(args[1], Value::Null) {
                return Ok(Value::Null);
            }
            let unit = match &args[0] {
                Value::Str(s) => s.to_lowercase(),
                other => {
                    return Err(wrong_argument(name, "unit must be a string", other.type_name()));
                }
            };
            let Some(mut p) = local_datetime_parts(&args[1]) else {
                return Err(EvalError::Function {
                    name: name.to_string(),
                    detail: format!("cannot truncate a {} to a datetime", args[1].type_name()),
                });
            };
            truncate_dt(&unit, &mut p).map_err(|detail| EvalError::Function {
                name: name.to_string(),
                detail,
            })?;
            let fraction = i64::from(p.nanos);
            let local = dt_local_seconds(&p);
            let truncated = if name == "datetime.truncate" {
                // The zone is asked again: a summer's day is in its year, whose
                // first is a winter's. The value's own offset stays where the
                // wall clock has it still, so truncating moves no value forward
                // or back by the hour a zone has twice.
                let (epoch_seconds, offset_seconds) = p
                    .zone
                    .as_deref()
                    .and_then(|z| zone_at_wall(z, local, Some(p.offset)))
                    .unwrap_or((local - i64::from(p.offset), p.offset));
                Value::DateTime {
                    epoch_seconds,
                    nanos: p.nanos,
                    offset_seconds,
                    zone: p.zone,
                }
            } else {
                Value::LocalDateTime {
                    epoch_seconds: local,
                    nanos: p.nanos,
                }
            };
            // Overrides after truncation reuse the construction grammar over the
            // truncated value as a `datetime` base (handles the calendar selectors
            // and sub-second keys, not just y/m/d/h/m/s).
            match args.get(2) {
                Some(Value::Null) => Ok(Value::Null),
                Some(Value::Map(m)) => {
                    let mut merged = m.clone();
                    crate::temporal::fields::keep_the_truncated_fraction(&unit, fraction, &mut merged);
                    merged.insert("datetime".to_string(), truncated);
                    temporal_map_construct(
                        name.strip_suffix(".truncate").unwrap_or(name),
                        &merged,
                        zones,
                        false,
                    )
                }
                _ => Ok(truncated),
            }
        }
        "time.truncate" | "localtime.truncate" => {
            if args.len() != 2 && args.len() != 3 {
                return Err(EvalError::Function {
                    name: name.to_string(),
                    detail: "takes (unit, temporal[, map])".to_string(),
                });
            }
            if matches!(args[1], Value::Null) {
                return Ok(Value::Null);
            }
            let unit = match &args[0] {
                Value::Str(s) => s.to_lowercase(),
                other => {
                    return Err(wrong_argument(name, "unit must be a string", other.type_name()));
                }
            };
            let Some((mut nanos, offset)) = time_of_day_of(&args[1]) else {
                return Err(EvalError::Function {
                    name: name.to_string(),
                    detail: format!("cannot truncate a {} to a time", args[1].type_name()),
                });
            };
            nanos = truncate_tod(&unit, nanos).map_err(|detail| EvalError::Function {
                name: name.to_string(),
                detail,
            })?;
            let truncated = if name == "time.truncate" {
                Value::Time {
                    nanos,
                    offset_seconds: offset,
                }
            } else {
                Value::LocalTime(nanos)
            };
            match args.get(2) {
                Some(Value::Null) => Ok(Value::Null),
                Some(Value::Map(m)) => {
                    let mut merged = m.clone();
                    crate::temporal::fields::keep_the_truncated_fraction(&unit, nanos, &mut merged);
                    merged.insert("time".to_string(), truncated);
                    temporal_map_construct(
                        name.strip_suffix(".truncate").unwrap_or(name),
                        &merged,
                        zones,
                        false,
                    )
                }
                _ => Ok(truncated),
            }
        }
        "duration.between" | "duration.inmonths" | "duration.indays" | "duration.inseconds" => {
            arity(name, &args, 2)?;
            if matches!(args[0], Value::Null) || matches!(args[1], Value::Null) {
                return Ok(Value::Null);
            }
            let (Some(mut a), Some(mut b)) = (tparts(&args[0]), tparts(&args[1])) else {
                let got = format!("{} and {}", args[0].type_name(), args[1].type_name());
                return Err(wrong_kind(name, "takes two temporal values", got));
            };
            // A local operand paired with a zoned one borrows its zone (DST-aware).
            borrow_zone(&mut a, &b, zones);
            borrow_zone(&mut b, &a, zones);
            Ok(match name {
                "duration.between" => {
                    let (months, days, seconds, nanos) = duration_between(&a, &b);
                    Value::Duration {
                        months,
                        days,
                        seconds,
                        nanos,
                    }
                }
                "duration.inmonths" => Value::Duration {
                    months: duration_between(&a, &b).0,
                    days: 0,
                    seconds: 0,
                    nanos: 0,
                },
                "duration.indays" => Value::Duration {
                    months: 0,
                    days: (duration_total_ns(&a, &b) / NANOS_PER_DAY) as i64,
                    seconds: 0,
                    nanos: 0,
                },
                // inseconds: the whole span in seconds+nanos, the nanoseconds
                // carried into the seconds as every duration's are (ledger
                // L-2271): cut toward zero, a negative span was a second
                // form of the same duration, equal to it in no comparison.
                _ => {
                    let all = duration_total_ns(&a, &b);
                    Value::Duration {
                        months: 0,
                        days: 0,
                        seconds: all.div_euclid(1_000_000_000) as i64,
                        nanos: all.rem_euclid(1_000_000_000) as i32,
                    }
                }
            })
        }
        "tostring" => {
            arity(name, &args, 1)?;
            Ok(match &args[0] {
                Value::Null => Value::Null,
                Value::Str(s) => Value::Str(s.clone()),
                Value::Int(i) => Value::Str(i.to_string()),
                Value::Float(f) => Value::Str(crate::float_text(*f)),
                Value::Bool(b) => Value::Str(b.to_string()),
                t @ (Value::Date(_)
                | Value::Time { .. }
                | Value::LocalTime(_)
                | Value::DateTime { .. }
                | Value::LocalDateTime { .. }
                | Value::Duration { .. }) => Value::Str(crate::temporal_text(t)),
                Value::Vector(v) => Value::Str(v.render()),
                Value::Matrix(m) => Value::Str(m.render()),
                Value::Sparse(s) => Value::Str(s.render()),
                Value::Point(p) => Value::Str(p.render()),
                other => {
                    return Err(wrong_kind(name, "takes a scalar", other.type_name()));
                }
            })
        }
        // `toFloatList` / `toIntegerList`: a LIST or a VECTOR, element by
        // element through `toFloat` / `toInteger`, an element that does not
        // convert becoming null — Neo4j's rule. How a VECTOR is read as a
        // list, since it cannot be indexed.
        // ── engram.matrix / engram.maxsim: ENGRAM EXTENSIONS (D7) ────────────
        // Late interaction's storage and scoring after embedding: a passage's
        // token vectors as one compact MATRIX value, and ColBERT's MaxSim.
        "engram.matrix" => {
            arity(name, &args, 3)?;
            let refuse = |detail: String| EvalError::Function {
                name: name.to_string(),
                detail,
            };
            let kind = match &args[2] {
                Value::Str(s) => s.to_ascii_uppercase(),
                other => {
                    return Err(refuse(format!(
                        "the code type must be FLOAT16, INTEGER8 or BINARY, got {}",
                        other.type_name()
                    )));
                }
            };
            if matches!(args[0], Value::Null) || matches!(args[1], Value::Null) {
                return Ok(Value::Null);
            }
            let dim = match &args[1] {
                Value::Int(d) if *d > 0 => *d as usize,
                other => return Err(refuse(format!("the dimension must be a positive integer, got {other:?}"))),
            };
            let rows: Vec<Vec<f64>> = match &args[0] {
                Value::Matrix(m) => m.rows_f32().into_iter().map(|r| r.into_iter().map(f64::from).collect()).collect(),
                Value::List(items) => {
                    let mut rows = Vec::with_capacity(items.len());
                    for (i, r) in items.iter().enumerate() {
                        rows.push(vector_coords(name, &format!("row {i}"), r)?);
                    }
                    rows
                }
                other => {
                    return Err(refuse(format!(
                        "the rows must be a list of vectors, got {}",
                        other.type_name()
                    )));
                }
            };
            crate::MatrixValue::from_rows(&rows, dim, &kind)
                .map(|m| Value::Matrix(std::sync::Arc::new(m)))
                .map_err(refuse)
        }
        "engram.matrix.rows" | "engram.matrix.dimension" | "engram.matrix.tolist" => {
            arity(name, &args, 1)?;
            match &args[0] {
                Value::Null => Ok(Value::Null),
                Value::Matrix(m) => Ok(match name {
                    "engram.matrix.rows" => Value::Int(m.rows as i64),
                    "engram.matrix.dimension" => Value::Int(m.dim as i64),
                    _ => matrix_as_list(m),
                }),
                other => Err(wrong_kind(name, "takes a MATRIX", other.type_name())),
            }
        }
        "engram.maxsim" | "engram.maxsim.normalized" => {
            arity(name, &args, 2)?;
            if matches!(args[0], Value::Null) || matches!(args[1], Value::Null) {
                return Ok(Value::Null);
            }
            let q = matrix_rows(name, "query", &args[0])?;
            let d = matrix_rows(name, "document", &args[1])?;
            if q[0].len() != d[0].len() {
                return Err(EvalError::Function {
                    name: name.to_string(),
                    detail: format!(
                        "the query's dimension {} is not the document's {}",
                        q[0].len(),
                        d[0].len()
                    ),
                });
            }
            let s = crate::maxsim(&q, &d);
            Ok(Value::Float(if name == "engram.maxsim" { s } else { s / q.len() as f64 }))
        }
        // Needs the graph's embedding provider: evaluated in `eval_inner`
        // through the hooks, so reaching here means there is no graph.
        "ai.text.embed" => Err(EvalError::GraphDependent("ai.text.embed")),
        // ── engram.sparse: ENGRAM EXTENSIONS (D8) ──────────────────────────
        // Learned sparse retrieval's value: term ids with weights.
        "engram.sparse" => {
            let refuse = |detail: String| EvalError::Function {
                name: name.to_string(),
                detail,
            };
            match args.len() {
                1 => match &args[0] {
                    Value::Null => Ok(Value::Null),
                    v => sparse_arg(v).map(|s| Value::Sparse(std::sync::Arc::new(s))).map_err(refuse),
                },
                2 => {
                    if matches!(args[0], Value::Null) || matches!(args[1], Value::Null) {
                        return Ok(Value::Null);
                    }
                    let (Value::List(terms), Value::List(weights)) = (&args[0], &args[1]) else {
                        return Err(refuse("takes a {term: weight} map, or a list of term ids and a list of weights".into()));
                    };
                    if terms.len() != weights.len() {
                        return Err(refuse(format!(
                            "{} term ids and {} weights",
                            terms.len(),
                            weights.len()
                        )));
                    }
                    let mut pairs = Vec::with_capacity(terms.len());
                    for (t, w) in terms.iter().zip(weights.iter()) {
                        let t = match t {
                            Value::Int(n) if (0..=i64::from(u32::MAX)).contains(n) => *n as u32,
                            other => return Err(refuse(format!("{other:?} is not a term id"))),
                        };
                        let w = match w {
                            Value::Int(n) => *n as f64,
                            Value::Float(f) => *f,
                            other => return Err(refuse(format!("{other:?} is not a weight"))),
                        };
                        pairs.push((t, w));
                    }
                    crate::SparseValue::from_pairs(pairs)
                        .map(|s| Value::Sparse(std::sync::Arc::new(s)))
                        .map_err(refuse)
                }
                n => Err(refuse(format!("takes 1 or 2 arguments, got {n}"))),
            }
        }
        "engram.sparse.dot" => {
            arity(name, &args, 2)?;
            if matches!(args[0], Value::Null) || matches!(args[1], Value::Null) {
                return Ok(Value::Null);
            }
            let refuse = |detail: String| EvalError::Function {
                name: name.to_string(),
                detail,
            };
            let a = sparse_arg(&args[0]).map_err(refuse)?;
            let b = sparse_arg(&args[1]).map_err(refuse)?;
            Ok(Value::Float(a.dot(&b)))
        }
        "engram.sparse.tomap" => {
            arity(name, &args, 1)?;
            match &args[0] {
                Value::Null => Ok(Value::Null),
                Value::Sparse(s) => Ok(s.to_map()),
                other => Err(wrong_kind(name, "takes a SPARSE", other.type_name())),
            }
        }
        "tofloatlist" | "tointegerlist" | "tostringlist" | "tobooleanlist" => {
            arity(name, &args, 1)?;
            let items: Vec<Value> = match &args[0] {
                Value::Null => return Ok(Value::Null),
                Value::List(items) => items.iter().cloned().collect(),
                Value::Vector(v) if name.starts_with("tof") || name.starts_with("toi") => v.to_values(),
                other => {
                    let takes = if name.starts_with("tof") || name.starts_with("toi") {
                        "a LIST or a VECTOR"
                    } else {
                        "a LIST"
                    };
                    return Err(wrong_kind(name, &format!("takes {takes}"), other.type_name()));
                }
            };
            let one = match name {
                "tofloatlist" => "tofloatornull",
                "tointegerlist" => "tointegerornull",
                "tostringlist" => "tostringornull",
                _ => "tobooleanornull",
            };
            let mut out = Vec::with_capacity(items.len());
            for x in items {
                // One scalar from one value: nothing to charge (`call_charged`).
                out.push(call_function_uncharged(one, vec![x], now_ms, zones)?);
            }
            Ok(Value::List(out.into()))
        }
        "tointeger" => {
            arity(name, &args, 1)?;
            Ok(match &args[0] {
                Value::Null => Value::Null,
                Value::Int(i) => Value::Int(*i),
                Value::Float(f) => Value::Int(*f as i64),
                // An unparseable string is NULL, not an error — openCypher's
                // choice. A float-shaped string (`'2.9'`, `'1.7'`) parses then
                // truncates toward zero (→ 2, 1), matching Neo4j.
                Value::Str(s) => {
                    let t = s.trim();
                    t.parse::<i64>()
                        .map(Value::Int)
                        .or_else(|_| t.parse::<f64>().map(|f| Value::Int(f as i64)))
                        .unwrap_or(Value::Null)
                }
                Value::Bool(b) => Value::Int(i64::from(*b)),
                other => {
                    return Err(wrong_kind(name, "takes a scalar", other.type_name()));
                }
            })
        }
        "tofloat" => {
            arity(name, &args, 1)?;
            Ok(match &args[0] {
                Value::Null => Value::Null,
                Value::Int(i) => Value::Float(*i as f64),
                Value::Float(f) => Value::Float(*f),
                Value::Str(s) => s.trim().parse().map(Value::Float).unwrap_or(Value::Null),
                other => {
                    return Err(wrong_kind(name, "takes a number or string", other.type_name()));
                }
            })
        }
        "toupper" | "tolower" | "trim" | "btrim" => {
            arity(name, &args, 1)?;
            match &args[0] {
                Value::Null => Ok(Value::Null),
                Value::Str(s) => Ok(Value::Str(match name {
                    "toupper" => s.to_uppercase(),
                    "tolower" => s.to_lowercase(),
                    _ => s.trim().to_string(),
                })),
                other => Err(wrong_kind(name, "takes a string", other.type_name())),
            }
        }
        "split" => {
            arity(name, &args, 2)?;
            match (&args[0], &args[1]) {
                (Value::Null, _) | (_, Value::Null) => Ok(Value::Null),
                // An empty text is answered before what it is split at is looked at, as Neo4j does.
                (Value::Str(s), _) if s.is_empty() => Ok(Value::List(vec![Value::Str(String::new())].into())),
                (Value::Str(s), Value::List(at)) => {
                    let Some(at) = separators_of(name, at)? else {
                        return Ok(Value::Null);
                    };
                    // Counted and filled as at one separator, below.
                    let Some(n) = crate::split_text::count_between_any(s, &at) else {
                        return Err(EvalError::Cancelled);
                    };
                    let mut out = list_with_exactly(n)?;
                    crate::split_text::between_any(s, &at, |piece| {
                        out.push(Value::Str(piece.to_string()));
                        if out.len().is_multiple_of(GROWTH_FROM) {
                            building_left(n - out.len());
                        }
                        Ok(())
                    })?;
                    Ok(Value::List(out.into()))
                }
                (Value::Str(s), Value::Str(sep)) => {
                    // Its pieces, counted as they were charged, in one
                    // buffer of their count, the advance stepped down as it
                    // fills (ledger L-2622): collected, it grew as it went.
                    let n = crate::split_text::pieces(s, sep).count();
                    let mut out = list_with_exactly(n)?;
                    for piece in crate::split_text::pieces(s, sep) {
                        out.push(Value::Str(piece.to_string()));
                        if out.len().is_multiple_of(GROWTH_FROM) {
                            building_left(n - out.len());
                        }
                    }
                    Ok(Value::List(out.into()))
                }
                (a, b) => Err(wrong_kind(
                    name,
                    "takes a string and what to split it at, a string or a list of strings",
                    format!("{}, {}", a.type_name(), b.type_name()),
                )),
            }
        }
        "range" => {
            if args.len() < 2 || args.len() > 3 {
                return Err(EvalError::Function {
                    name: name.to_string(),
                    detail: format!("takes 2 or 3 arguments, got {}", args.len()),
                });
            }
            // Each as Neo4j's run time takes it (`integer_argument`, ledger L-2365): a Float truncated, held to no
            // range, so a step that truncates to 0 is refused as a 0 is.
            let as_int = integer_argument;
            let (Some(start), Some(end)) = (as_int(&args[0]), as_int(&args[1])) else {
                let got = format!("{}, {}", args[0].type_name(), args[1].type_name());
                return Err(wrong_argument(name, "bounds must be integers", got));
            };
            let step = match args.get(2) {
                None => 1,
                Some(v) => {
                    as_int(v).ok_or_else(|| wrong_argument(name, "step must be an integer", v.type_name()))?
                }
            };
            if step == 0 {
                return Err(EvalError::Function {
                    name: name.to_string(),
                    detail: "step must not be zero".to_string(),
                });
            }
            // Its length known before a value is made (ledger L-2622): one
            // buffer of it, never grown, and charged in advance
            // (`charge_before_building`), what is not made yet told as such
            // every 4,096 values, so the server counts as held only what the
            // process can show.
            let len = {
                let (start, end, step) = (i128::from(start), i128::from(end), i128::from(step));
                if (step > 0 && end < start) || (step < 0 && end > start) { 0 } else { (end - start) / step + 1 }
            };
            let len = usize::try_from(len).unwrap_or(usize::MAX);
            let mut out = list_with_exactly(len)?;
            let told = len >= GROWTH_FROM;
            let mut v = start;
            // range() is INCLUSIVE of the end — a fence-post the corpus
            // depends on (`range(0, n-1)` idioms everywhere).
            while (step > 0 && v <= end) || (step < 0 && v >= end) {
                // A range is a loop of its own: `range(1, 10^9)` builds for
                // as long as a statement may run.
                crate::cancel::checkpoint(out.len())?;
                out.push(Value::Int(v));
                if told && out.len().is_multiple_of(GROWTH_FROM) {
                    building_left(len - out.len());
                }
                v = match v.checked_add(step) {
                    Some(v) => v,
                    None => break,
                };
            }
            if told {
                building_left(0);
            }
            Ok(Value::List(out.into()))
        }
        "keys" => {
            arity(name, &args, 1)?;
            match &args[0] {
                Value::Null => Ok(Value::Null),
                Value::Map(m) | Value::Node { props: m, .. } | Value::Rel { props: m, .. } => Ok(
                    Value::List(m.keys().map(|k| Value::Str(k.clone())).collect::<Vec<_>>().into()),
                ),
                other => Err(wrong_kind(name, "takes a map", other.type_name())),
            }
        }
        "labels" => {
            arity(name, &args, 1)?;
            match &args[0] {
                Value::Null => Ok(Value::Null),
                Value::Node { labels, .. } => Ok(Value::List(
                    labels.iter().map(|l| Value::Str(l.clone())).collect::<Vec<_>>().into(),
                )),
                other => Err(wrong_kind(name, "takes a node", other.type_name())),
            }
        }
        "type" => {
            arity(name, &args, 1)?;
            match &args[0] {
                Value::Null => Ok(Value::Null),
                Value::Rel { rel_type, .. } => Ok(Value::Str(rel_type.clone())),
                other => Err(wrong_kind(name, "takes a relationship", other.type_name())),
            }
        }
        "id" => {
            arity(name, &args, 1)?;
            match &args[0] {
                Value::Null => Ok(Value::Null),
                Value::Node { id, .. } | Value::Rel { id, .. } => i64::try_from(*id)
                    .map(Value::Int)
                    .map_err(|_| EvalError::Overflow("id")),
                other => Err(wrong_kind(name, "takes a node or relationship", other.type_name())),
            }
        }
        "elementid" => {
            // elementId is a STRING in Bolt 5 — the corpus's primary
            // identity, 65 call sites.
            arity(name, &args, 1)?;
            match &args[0] {
                Value::Null => Ok(Value::Null),
                Value::Node { id, .. } => Ok(Value::Str(format!("n:{id}"))),
                Value::Rel { id, .. } => Ok(Value::Str(format!("r:{id}"))),
                other => Err(wrong_kind(name, "takes a node or relationship", other.type_name())),
            }
        }
        "properties" => {
            arity(name, &args, 1)?;
            match &args[0] {
                Value::Null => Ok(Value::Null),
                Value::Node { props, .. } | Value::Rel { props, .. } => {
                    Ok(Value::Map(props.clone()))
                }
                Value::Map(m) => Ok(Value::Map(m.clone())),
                other => Err(wrong_kind(name, "takes a node, relationship or map", other.type_name())),
            }
        }
        "startnode" | "endnode" => {
            // Returns the node ID as an integer in this slice; the
            // interpreter substitutes the full node where it has the graph.
            arity(name, &args, 1)?;
            match &args[0] {
                Value::Null => Ok(Value::Null),
                Value::Rel { src, dst, .. } => {
                    let v = if name == "startnode" { *src } else { *dst };
                    i64::try_from(v)
                        .map(Value::Int)
                        .map_err(|_| EvalError::Overflow("node id"))
                }
                other => Err(wrong_kind(name, "takes a relationship", other.type_name())),
            }
        }
        "exists" => {
            // The legacy exists(n.prop) form: null-ness of the argument.
            arity(name, &args, 1)?;
            Ok(Value::Bool(!matches!(args[0], Value::Null)))
        }

        // ── vector ────────────────────────────────────────────────────────
        // Neo4j's index scores, on [0, 1] with 1 the best match: `(1 + cos) / 2`
        // and `1 / (1 + d²)`. Computed in f64 with the formula the vector
        // index's own scoring uses (see `cosine_f64`), not in Neo4j's f32:
        // its f32 bits come from Lucene's dot product, whose accumulation
        // order varies with the vector length and the CPU, so they are not a
        // reproducible target — agreeing with `db.index.vector.queryNodes`
        // is. Against Neo4j the two agree to f32 precision.
        "vector.similarity.cosine" | "vector.similarity.euclidean" => {
            arity(name, &args, 2)?;
            if matches!(args[0], Value::Null) || matches!(args[1], Value::Null) {
                return Ok(Value::Null);
            }
            let cosine = name == "vector.similarity.cosine";
            // Validated in Neo4j's order: `a` whole, then `b`, then the
            // dimensions — so the refusal names the argument Neo4j's does.
            let a = vector_coords(name, "a", &args[0])?;
            if cosine {
                cosine_valid(name, "a", &a)?;
            }
            let b = vector_coords(name, "b", &args[1])?;
            if cosine {
                cosine_valid(name, "b", &b)?;
            }
            same_dimension(name, &a, &b)?;
            Ok(Value::Float(if cosine {
                // Neo4j floors the score at 0 (`Math.max(…, 0)`): opposite
                // vectors can round a hair below it.
                ((1.0 + cosine_f64(&a, &b)) / 2.0).max(0.0)
            } else {
                let square: f64 = a.iter().zip(&b).map(|(x, y)| (x - y) * (x - y)).sum();
                1.0 / (1.0 + square)
            }))
        }
        "point" => {
            arity(name, &args, 1)?;
            let refused = |detail: String| EvalError::Function { name: name.to_string(), detail };
            match &args[0] {
                Value::Null => Ok(Value::Null),
                Value::Map(m) => match crate::PointValue::from_map(m) {
                    Ok(p) => Ok(p.map_or(Value::Null, Value::Point)),
                    Err(e) => Err(refused(e.to_string())),
                },
                other => Err(wrong_kind(name, "takes a map", other.type_name())),
            }
        }
        "point.distance" | "point.withinbbox" => {
            let wants = if name == "point.distance" { 2 } else { 3 };
            arity(name, &args, wants)?;
            let point = |a: &Value| if let Value::Point(p) = a { Some(*p) } else { None };
            let points: Vec<crate::PointValue> = args.iter().filter_map(point).collect();
            match points.as_slice() {
                [a, b] if wants == 2 => Ok(a.distance(b).map_or(Value::Null, Value::Float)),
                [p, low, high] => Ok(p.within(low, high).map_or(Value::Null, Value::Bool)),
                // One of them is no point: null, whatever else it is, as in Neo4j.
                _ => Ok(Value::Null),
            }
        }
        // Neo4j's `vector(value, dimension, coordinateType)` (2025.10): a
        // VECTOR value. The length must equal the dimension and every
        // coordinate must be representable in the type (a fraction truncates
        // into an integer type, as Neo4j coerces; out of range is refused).
        // The value may be a list, its string form `'[1, 2, 3]'`, or a vector.
        "vector" => {
            arity(name, &args, 3)?;
            let refuse = |detail: String| EvalError::Function {
                name: name.to_string(),
                detail,
            };
            let ty = match &args[2] {
                Value::Str(s) => vector_coordinate_type(&s.to_ascii_uppercase()).ok_or_else(|| {
                    refuse(format!("`{s}` is not a vector coordinate type"))
                })?,
                other => {
                    return Err(refuse(format!(
                        "the coordinate type must be a type name, got {}",
                        other.type_name()
                    )));
                }
            };
            if matches!(args[0], Value::Null) || matches!(args[1], Value::Null) {
                return Ok(Value::Null);
            }
            let dim = match &args[1] {
                Value::Int(d) if (1..=4096).contains(d) => *d as usize,
                other => {
                    return Err(refuse(format!(
                        "the dimension must be an integer from 1 to 4096, got {other:?}"
                    )));
                }
            };
            let parsed;
            let converted;
            let items: &[Value] = match &args[0] {
                Value::List(items) => items,
                Value::Vector(v) => {
                    converted = v.to_values();
                    &converted
                }
                Value::Str(s) => {
                    // The reader stops at `MAX_VALUE_DEPTH`, so a string of
                    // brackets is refused here rather than read to its end.
                    parsed = crate::json::from_json(s).map_err(|_| {
                        refuse(format!("`{s}` is not a list of numbers"))
                    })?;
                    match &parsed {
                        Value::List(items) => items,
                        _ => return Err(refuse(format!("`{s}` is not a list of numbers"))),
                    }
                }
                other => {
                    return Err(refuse(format!(
                        "the value must be a list or its string form, got {}",
                        other.type_name()
                    )));
                }
            };
            if items.len() != dim {
                return Err(refuse(format!(
                    "the value has {} coordinates, but the dimension is {dim}",
                    items.len()
                )));
            }
            let mut out = Vec::with_capacity(dim);
            for (i, x) in items.iter().enumerate() {
                out.push(vector_coordinate(ty, x).ok_or_else(|| {
                    refuse(format!(
                        "coordinate {i} ({x:?}) is not a {} value",
                        ty.keyword()
                    ))
                })?);
            }
            Ok(Value::Vector(std::sync::Arc::new(typed_vector(ty, &out))))
        }
        "vector_distance" => {
            arity(name, &args, 3)?;
            // The metric first: Neo4j checks it at compile time, so an
            // unknown one is refused even where a null vector would answer
            // null.
            let metric = vector_metric(name, &args[2], &VectorMetric::DISTANCE)?;
            if matches!(args[0], Value::Null) || matches!(args[1], Value::Null) {
                return Ok(Value::Null);
            }
            let a = vector_coords(name, "vector1", &args[0])?;
            let b = vector_coords(name, "vector2", &args[1])?;
            same_dimension(name, &a, &b)?;
            Ok(Value::Float(vector_distance_f32(metric, &a, &b)))
        }
        "vector_norm" => {
            arity(name, &args, 2)?;
            let metric = vector_metric(name, &args[1], &VectorMetric::NORM)?;
            if matches!(args[0], Value::Null) {
                return Ok(Value::Null);
            }
            let v = vector_coords(name, "vector", &args[0])?;
            Ok(Value::Float(vector_norm_f32(metric, &v)))
        }
        "vector_dimension_count" => {
            arity(name, &args, 1)?;
            if matches!(args[0], Value::Null) {
                return Ok(Value::Null);
            }
            let v = vector_coords(name, "vector", &args[0])?;
            i64::try_from(v.len())
                .map(Value::Int)
                .map_err(|_| EvalError::Overflow("vector_dimension_count"))
        }

        // ── engram.bits: ENGRAM EXTENSIONS, not Neo4j functions ─────────────
        // Bitwise work on binary codes: an INTEGER is one 64-bit word in two's
        // complement, a LIST<INTEGER> a code of several. Hamming distance
        // between two codes is `popcount(xor(a, b))` — which is NOT
        // `vector_distance(a, b, HAMMING)`: Neo4j's HAMMING counts differing
        // ELEMENTS, not differing bits.
        "engram.bits.and" | "engram.bits.or" | "engram.bits.xor" => {
            arity(name, &args, 2)?;
            if matches!(args[0], Value::Null) || matches!(args[1], Value::Null) {
                return Ok(Value::Null);
            }
            let op: fn(i64, i64) -> i64 = match name {
                "engram.bits.and" => |x, y| x & y,
                "engram.bits.or" => |x, y| x | y,
                _ => |x, y| x ^ y,
            };
            match (&args[0], &args[1]) {
                (Value::Int(x), Value::Int(y)) => Ok(Value::Int(op(*x, *y))),
                (Value::List(xs), Value::List(ys)) => {
                    let xs = bit_words(name, "a", xs)?;
                    let ys = bit_words(name, "b", ys)?;
                    if xs.len() != ys.len() {
                        return Err(EvalError::Function {
                            name: name.to_string(),
                            detail: format!(
                                "the lists must have the same length, got {} and {}",
                                xs.len(),
                                ys.len()
                            ),
                        });
                    }
                    Ok(Value::List(
                        xs.iter()
                            .zip(&ys)
                            .map(|(x, y)| Value::Int(op(*x, *y)))
                            .collect::<Vec<_>>()
                            .into(),
                    ))
                }
                (a, b) => Err(wrong_kind(
                    name,
                    "takes two INTEGERs or two LIST<INTEGER>",
                    format!("{} and {}", a.type_name(), b.type_name()),
                )),
            }
        }
        "engram.bits.popcount" => {
            arity(name, &args, 1)?;
            match &args[0] {
                Value::Null => Ok(Value::Null),
                // The set bits of the 64-bit two's-complement word: -1 is 64.
                Value::Int(x) => Ok(Value::Int(i64::from(x.count_ones()))),
                Value::List(xs) => Ok(Value::Int(
                    bit_words(name, "x", xs)?
                        .iter()
                        .map(|w| i64::from(w.count_ones()))
                        .sum(),
                )),
                other => Err(wrong_kind(name, "takes an INTEGER or a LIST<INTEGER>", other.type_name())),
            }
        }

        "normalize" => {
            let Some((text, after)) = args.split_first() else {
                return Err(EvalError::Function { name: name.to_string(), detail: "takes 1 or 2 argument(s), got 0".into() });
            };
            let form = normal_form(name, after)?;
            match text {
                Value::Null => Ok(Value::Null),
                Value::Str(s) => Ok(Value::Str(crate::unicode::normalized(form, s)?)),
                other => Err(wrong_kind(name, "takes a string", other.type_name())),
            }
        }
        // `x IS NORMALIZED`: of what is no text it is unknown, as of a null.
        crate::unicode::NORMALIZED_TEST => {
            arity(name, &args, 2)?;
            let form = normal_form(name, &args[1..])?;
            match &args[0] {
                Value::Str(s) => Ok(Value::Bool(crate::unicode::is_normalized(form, s)?)),
                _ => Ok(Value::Null),
            }
        }

        // ── The five live APOC functions ────────────────────────────────
        "apoc.convert.tojson" => {
            arity(name, &args, 1)?;
            Ok(Value::Str(json::to_json(&args[0])))
        }
        "apoc.convert.fromjsonlist" => {
            arity(name, &args, 1)?;
            let Value::Str(s) = &args[0] else {
                return match &args[0] {
                    Value::Null => Ok(Value::Null),
                    other => Err(EvalError::Function {
                        name: name.to_string(),
                        detail: format!("takes a string, got {}", other.type_name()),
                    }),
                };
            };
            match json::parse_json(s) {
                Ok(Value::List(l)) => shallow(Value::List(l), name),
                Ok(other) => Err(EvalError::Function {
                    name: name.to_string(),
                    detail: format!("JSON was a {}, not a list", other.type_name()),
                }),
                Err(e) => Err(json_refused(name, e)),
            }
        }
        "apoc.convert.fromjsonmap" => {
            arity(name, &args, 1)?;
            let Value::Str(s) = &args[0] else {
                return match &args[0] {
                    Value::Null => Ok(Value::Null),
                    other => Err(EvalError::Function {
                        name: name.to_string(),
                        detail: format!("takes a string, got {}", other.type_name()),
                    }),
                };
            };
            match json::parse_json(s) {
                Ok(Value::Map(m)) => shallow(Value::Map(m), name),
                Ok(other) => Err(EvalError::Function {
                    name: name.to_string(),
                    detail: format!("JSON was a {}, not a map", other.type_name()),
                }),
                Err(e) => Err(json_refused(name, e)),
            }
        }
        "apoc.coll.toset" => {
            arity(name, &args, 1)?;
            match args.pop().expect("arity") {
                Value::Null => Ok(Value::Null),
                Value::List(items) => {
                    // First occurrence wins, order preserved — APOC's
                    // behaviour, and the one a dedup caller expects. How many
                    // it keeps is bounded by its input, not known: it grows,
                    // charged (ledger L-2622).
                    let mut out: Vec<Value> = Vec::new();
                    for item in items.iter() {
                        if !out.iter().any(|v| v.eq3(item) == Truth::True) {
                            grow_list(&mut out, 1)?;
                            out.push(item.clone());
                        }
                    }
                    Ok(Value::List(out.into()))
                }
                other => Err(EvalError::Function {
                    name: name.to_string(),
                    detail: format!("takes a list, got {}", other.type_name()),
                }),
            }
        }
        "apoc.coll.min" => {
            arity(name, &args, 1)?;
            match &args[0] {
                Value::Null => Ok(Value::Null),
                Value::List(items) => {
                    let mut best: Option<&Value> = None;
                    for item in items.iter() {
                        if matches!(item, Value::Null) {
                            continue; // nulls are skipped, as the aggregate does
                        }
                        best = Some(match best {
                            None => item,
                            Some(b) => {
                                // Two numbers by the order `min` sorts them
                                // in (a NaN the greatest); else by `<`.
                                let below = item.number_order(b).map_or_else(|| item.lt3(b) == Truth::True, std::cmp::Ordering::is_lt);
                                if below { item } else { b }
                            }
                        });
                    }
                    Ok(best.cloned().unwrap_or(Value::Null))
                }
                other => Err(EvalError::Function {
                    name: name.to_string(),
                    detail: format!("takes a list, got {}", other.type_name()),
                }),
            }
        }
        "timestamp" => {
            arity(name, &args, 0)?;
            match now_ms {
                Some(ms) => Ok(Value::Int(ms)),
                None => Err(EvalError::Function {
                    name: name.to_string(),
                    detail: "no wall clock is configured (time is injected, never ambient)".into(),
                }),
            }
        }
        "date" | "datetime" | "localdatetime" | "time" | "localtime" => {
            temporal_construct(name, args, now_ms, zones)
        }
        // The realtime/statement/transaction clocks all read the single injected
        // `now_ms` (Engram's time is injected, never ambient), so they behave exactly
        // like the base constructor — same null/now/string/map argument handling.
        n if n
            .strip_suffix(".realtime")
            .or_else(|| n.strip_suffix(".statement"))
            .or_else(|| n.strip_suffix(".transaction"))
            .is_some_and(|b| {
                matches!(
                    b,
                    "date" | "datetime" | "localdatetime" | "time" | "localtime"
                )
            }) =>
        {
            let base = n.split('.').next().expect("has a base component");
            temporal_construct(base, args, now_ms, zones)
        }
        "duration" => {
            arity(name, &args, 1)?;
            match args.pop().expect("arity") {
                Value::Null => Ok(Value::Null),
                Value::Str(s) => match crate::temporal::parse_duration(&s) {
                    Some((months, days, seconds, nanos)) => Ok(Value::Duration {
                        months,
                        days,
                        seconds,
                        nanos,
                    }),
                    None => Err(EvalError::Function {
                        name: name.to_string(),
                        detail: format!("`{s}` is not an ISO-8601 duration"),
                    }),
                },
                Value::Map(m) => {
                    let is_component = |k: &str| {
                        matches!(
                            k,
                            "years"
                                | "quarters"
                                | "months"
                                | "weeks"
                                | "days"
                                | "hours"
                                | "minutes"
                                | "seconds"
                                | "milliseconds"
                                | "microseconds"
                                | "nanoseconds"
                        )
                    };
                    // Fractional components cascade (Neo4j): a fractional month is
                    // the AVERAGE Gregorian month (2 629 746 s), a fractional day
                    // is 86 400 s; the seconds they produce carry WHOLE days into
                    // the day field, the rest into seconds. Integer maps keep the
                    // exact path below (f64 would lose precision on large spans).
                    if m.iter()
                        .any(|(k, v)| is_component(k) && matches!(v, Value::Float(_)))
                    {
                        let getf = |k: &str| -> Result<f64, EvalError> {
                            match m.get(k) {
                                None | Some(Value::Null) => Ok(0.0),
                                Some(Value::Int(v)) => Ok(*v as f64),
                                Some(Value::Float(v)) => Ok(*v),
                                Some(other) => Err(EvalError::Function {
                                    name: "duration".to_string(),
                                    detail: format!(
                                        "`{k}` must be a number, got {}",
                                        other.type_name()
                                    ),
                                }),
                            }
                        };
                        let months_total =
                            getf("years")? * 12.0 + getf("quarters")? * 3.0 + getf("months")?;
                        let days_total = getf("weeks")? * 7.0 + getf("days")?;
                        let time_secs = getf("hours")? * 3600.0
                            + getf("minutes")? * 60.0
                            + getf("seconds")?
                            + getf("milliseconds")? / 1e3
                            + getf("microseconds")? / 1e6
                            + getf("nanoseconds")? / 1e9;
                        // Past these `as i64` stops at i64's end, which for
                        // seconds is a duration, and another one.
                        if ![months_total, days_total, time_secs].iter().all(|x| x.abs() < 9.2e18) {
                            return Err(EvalError::Overflow("duration"));
                        }
                        let months = months_total.trunc() as i64;
                        let days_i = days_total.trunc() as i64;
                        let cascade = (months_total - months as f64) * 2_629_746.0
                            + (days_total - days_i as f64) * 86_400.0;
                        let cascade_days = (cascade / 86_400.0).trunc() as i64;
                        let total = time_secs + (cascade - cascade_days as f64 * 86_400.0);
                        let seconds = total.trunc() as i64;
                        // Carried (ledger L-2271): a negative fraction, and a
                        // fraction that rounds to a whole second, are not
                        // nanoseconds of a second.
                        let nanos = ((total - seconds as f64) * 1e9).round() as i64;
                        return Ok(norm_duration(months, days_i + cascade_days, seconds, nanos));
                    }
                    let get = |k: &str| -> Result<i64, EvalError> {
                        match m.get(k) {
                            None => Ok(0),
                            Some(Value::Int(v)) => Ok(*v),
                            Some(other) => Err(EvalError::Function {
                                name: "duration".to_string(),
                                detail: format!(
                                    "`{k}` must be an integer, got {}",
                                    other.type_name()
                                ),
                            }),
                        }
                    };
                    // In i128, which no map of i64s passes; what a duration
                    // cannot hold is refused below, and by the bounds.
                    let sum = |parts: &[(&str, i128)]| -> Result<i128, EvalError> {
                        parts.iter().try_fold(0i128, |total, (k, each)| Ok(total + i128::from(get(k)?) * each))
                    };
                    let months = sum(&[("years", 12), ("quarters", 3), ("months", 1)])?;
                    let days = sum(&[("weeks", 7), ("days", 1)])?;
                    let seconds = sum(&[("hours", 3600), ("minutes", 60), ("seconds", 1)])?;
                    let total_nanos =
                        sum(&[("milliseconds", 1_000_000), ("microseconds", 1_000), ("nanoseconds", 1)])?;
                    let seconds = seconds + total_nanos.div_euclid(1_000_000_000);
                    whole_duration(
                        i64::try_from(months).ok(),
                        i64::try_from(days).ok(),
                        i64::try_from(seconds).ok(),
                        total_nanos.rem_euclid(1_000_000_000) as i64,
                    )
                }
                other => Err(wrong_kind(name, "takes a string or map", other.type_name())),
            }
        }
        _ => {
            if (name.starts_with("apoc.") || name == crate::apoc::graph::ONLY)
                && let Some(answer) = crate::apoc::call(name, &args, crate::apoc::date::Around { now_ms, zones })
            {
                return answer.map_err(|e| crate::apoc::failed(name, e));
            }
            sometimes!("cypher.unknown function refused", true);
            Err(EvalError::UnknownFunction(name.to_string()))
        }
    }
}

// ─── valueType() ─────────────────────────────────────────────────────────────

/// What `valueType()` says of a value (ledger L-2220): Neo4j's name for its
/// most precise type, normalised as Neo4j 5 normalises a type. Held to
/// Neo4j 5.26.27's own answers (measured 2026-11-13: a scalar is `INTEGER NOT
/// NULL`, a null `NULL`, an empty list `LIST<NOTHING> NOT NULL`, a list of
/// nulls `LIST<NULL> NOT NULL`, `[1, 'a']` `LIST<STRING NOT NULL | INTEGER
/// NOT NULL> NOT NULL`, and a null anywhere in a list makes every member
/// type nullable: `[1, 'a', null]` is `LIST<STRING | INTEGER> NOT NULL`).
///
/// A list's member types are a closed dynamic union in Neo4j's fixed order
/// (BOOLEAN, STRING, INTEGER, FLOAT, the temporal types, DURATION, POINT,
/// NODE, RELATIONSHIP, then MAP, LIST and PATH), each named once; of two
/// list types the narrower is absorbed by the one that encompasses it, and
/// list types are ordered by their member types, fewer first. Engram's own
/// vector, matrix and sparse values, which Neo4j 5 has no type for, are
/// named VECTOR, MATRIX and SPARSE VECTOR, after RELATIONSHIP.
pub(crate) fn value_type(v: &Value) -> String {
    match v {
        Value::Null => "NULL".to_string(),
        Value::Peer { value, .. } => value_type(value),
        other => format!("{} NOT NULL", member_type_of(other).name()),
    }
}

/// A member of a list's type: a kind by its place in Neo4j's order, or a
/// list by its members' type.
#[derive(Debug, Clone, PartialEq, Eq)]
enum MemberType {
    Kind(u8, &'static str),
    List(ListType),
}

/// The type of a list's members: the members' types, normalised, and whether
/// a null is among the members.
#[derive(Debug, Clone, PartialEq, Eq)]
struct ListType {
    members: Vec<MemberType>,
    nullable: bool,
}

impl MemberType {
    /// Its place in the order (a list's is after MAP's and before PATH's).
    fn rank(&self) -> u8 {
        match self {
            MemberType::Kind(rank, _) => *rank,
            MemberType::List(_) => 21,
        }
    }

    /// Its name; a list's names its members' type.
    fn name(&self) -> String {
        match self {
            MemberType::Kind(_, name) => (*name).to_string(),
            MemberType::List(inner) => format!("LIST<{}>", inner.name()),
        }
    }

    /// Whether every value of this type is of `other`.
    fn within(&self, other: &MemberType) -> bool {
        match (self, other) {
            (MemberType::Kind(a, _), MemberType::Kind(b, _)) => a == b,
            (MemberType::List(a), MemberType::List(b)) => a.within(b),
            _ => false,
        }
    }

    fn order(&self, other: &MemberType) -> std::cmp::Ordering {
        match (self, other) {
            (MemberType::List(a), MemberType::List(b)) => a.order(b),
            _ => self.rank().cmp(&other.rank()),
        }
    }
}

impl ListType {
    fn of(items: &[Value]) -> ListType {
        let mut members: Vec<MemberType> = Vec::new();
        let mut nullable = false;
        for item in items {
            let item = match item {
                Value::Peer { value, .. } => value.as_ref(),
                other => other,
            };
            match item {
                Value::Null => nullable = true,
                other => {
                    let t = member_type_of(other);
                    if !members.contains(&t) {
                        members.push(t);
                    }
                }
            }
        }
        // A list type that another encompasses is absorbed by it.
        let mut kept: Vec<MemberType> = Vec::with_capacity(members.len());
        for (i, t) in members.iter().enumerate() {
            let absorbed = members.iter().enumerate().any(|(j, u)| j != i && t.within(u));
            if !absorbed {
                kept.push(t.clone());
            }
        }
        kept.sort_by(MemberType::order);
        ListType { members: kept, nullable }
    }

    /// Whether every value of this type is of `other`.
    fn within(&self, other: &ListType) -> bool {
        (!self.nullable || other.nullable) && self.members.iter().all(|m| other.members.iter().any(|o| m.within(o)))
    }

    /// Fewer members first, then member by member; a type without nulls
    /// before the same type with them.
    fn order(&self, other: &ListType) -> std::cmp::Ordering {
        self.members
            .len()
            .cmp(&other.members.len())
            .then_with(|| {
                for (a, b) in self.members.iter().zip(&other.members) {
                    let o = a.order(b);
                    if o != std::cmp::Ordering::Equal {
                        return o;
                    }
                }
                std::cmp::Ordering::Equal
            })
            .then(self.nullable.cmp(&other.nullable))
    }

    /// The members' type as Neo4j writes it inside `LIST<..>`.
    fn name(&self) -> String {
        if self.members.is_empty() {
            return if self.nullable { "NULL" } else { "NOTHING" }.to_string();
        }
        let tail = if self.nullable { "" } else { " NOT NULL" };
        self.members.iter().map(|m| format!("{}{tail}", m.name())).collect::<Vec<_>>().join(" | ")
    }
}

/// A value's kind by its rank in `valueType()`'s order, for a type predicate
/// (ledger L-2359): `None` for a null and for a list, whose type is its
/// members'.
pub(crate) fn member_rank(v: &Value) -> Option<u8> {
    match member_type_of(v) {
        MemberType::Kind(0, _) | MemberType::List(_) => None,
        MemberType::Kind(rank, _) => Some(rank),
    }
}

/// The member type of a value that is not null.
fn member_type_of(v: &Value) -> MemberType {
    use MemberType::Kind;
    match v {
        Value::Null => Kind(0, "NULL"),
        Value::Bool(_) => Kind(1, "BOOLEAN"),
        Value::Str(_) => Kind(2, "STRING"),
        Value::Int(_) => Kind(3, "INTEGER"),
        Value::Float(_) => Kind(4, "FLOAT"),
        Value::Date(_) => Kind(5, "DATE"),
        Value::LocalTime(_) => Kind(6, "LOCAL TIME"),
        Value::Time { .. } => Kind(7, "ZONED TIME"),
        Value::LocalDateTime { .. } => Kind(8, "LOCAL DATETIME"),
        Value::DateTime { .. } => Kind(9, "ZONED DATETIME"),
        Value::Duration { .. } => Kind(10, "DURATION"),
        Value::Point(_) => Kind(11, "POINT"),
        Value::Node { .. } => Kind(12, "NODE"),
        Value::Rel { .. } => Kind(13, "RELATIONSHIP"),
        Value::Vector(_) => Kind(14, "VECTOR"),
        Value::Matrix(_) => Kind(15, "MATRIX"),
        Value::Sparse(_) => Kind(16, "SPARSE VECTOR"),
        Value::Map(_) => Kind(20, "MAP"),
        Value::List(items) => MemberType::List(ListType::of(items)),
        Value::Path(_) => Kind(22, "PATH"),
        Value::Peer { value, .. } => member_type_of(value),
    }
}

/// A JSON function refusing its text. A document nested past
/// [`MAX_VALUE_DEPTH`] is refused as every other value that deep is, by the
/// name of the limit and of what would have built it; anything else is the
/// function saying what is wrong with the text.
///
/// The functions that PARSE are the one place a function given only a scalar
/// can return a nested value: the call site decides whether a result needs
/// measuring from whether an ARGUMENT nested, and a string does not. So the
/// bound is the reader's own (`json::parse_json` cannot build past the
/// limit), and each function measures what it hands back besides, so that
/// the rule is the same one every other construct is held to and does not
/// rest on the reader alone.
fn json_refused(name: &str, e: json::JsonError) -> EvalError {
    match e {
        json::JsonError::Nesting { .. } => {
            counted!("cypher.values refused past the nesting limit");
            EvalError::Nesting { what: name.to_string() }
        }
        json::JsonError::Malformed(detail) => EvalError::Function {
            name: name.to_string(),
            detail,
        },
    }
}

/// `round(value, precision[, mode])`: `value` to `precision` decimal places,
/// judged on its decimal digits as it is printed (1.55 is a tie at one place),
/// and not on its binary value. A tie goes as `mode` says, and as `HALF_UP`,
/// away from zero, with none; but with no mode and no places it goes up, as
/// `round(value)`'s does. A null in any place answers null.
fn round_to(args: &[Value]) -> Result<Value, EvalError> {
    // A number of another kind is a type error; a place or a mode that is none an argument's.
    let refused = |detail: String| {
        Err(EvalError::Function {
            name: "round".to_string(),
            detail,
        })
    };
    if args.len() > 3 {
        return refused(format!("takes 1 to 3 arguments, got {}", args.len()));
    }
    if args.iter().any(|a| matches!(a, Value::Null)) {
        return Ok(Value::Null);
    }
    let x = match &args[0] {
        Value::Int(i) => *i as f64,
        Value::Float(f) => *f,
        other => return Err(wrong_kind("round", "takes a number", other.type_name())),
    };
    let Some(places) = integer_argument(&args[1]) else {
        return Err(wrong_argument("round", "precision must be a whole number", args[1].type_name()));
    };
    let Ok(places) = usize::try_from(places) else {
        return refused("takes a number of places that is not negative".to_string());
    };
    let mode = match args.get(2) {
        None if places == 0 && x < 0.0 => "HALF_DOWN",
        None => "HALF_UP",
        Some(Value::Str(m)) => m.as_str(),
        Some(other) => return Err(wrong_argument("round", "mode must be a string", other.type_name())),
    };
    let modes = ["UP", "DOWN", "CEILING", "FLOOR", "HALF_UP", "HALF_DOWN", "HALF_EVEN"];
    let Some(mode) = modes.into_iter().find(|m| mode.eq_ignore_ascii_case(m)) else {
        return refused(format!("takes a mode of {}", modes.join(", ")));
    };
    if !x.is_finite() {
        return Ok(Value::Float(x));
    }
    // The shortest digits that read back as `x`, with no exponent.
    let text = format!("{}", x.abs());
    let (whole, parts) = text.split_once('.').unwrap_or((&text, ""));
    if parts.len() <= places {
        return Ok(Value::Float(x));
    }
    let (kept, rest) = parts.as_bytes().split_at(places);
    let over = rest.iter().any(|d| *d != b'0');
    let (tie, past) = (
        rest[0] == b'5' && rest[1..].iter().all(|d| *d == b'0'),
        rest[0] > b'5' || (rest[0] == b'5' && rest[1..].iter().any(|d| *d != b'0')),
    );
    let mut digits: Vec<u8> = whole.bytes().chain(kept.iter().copied()).collect();
    let odd = digits.last().is_some_and(|d| (d - b'0') % 2 == 1);
    let up = match mode {
        "UP" => over,
        "DOWN" => false,
        "CEILING" => over && x > 0.0,
        "FLOOR" => over && x < 0.0,
        "HALF_UP" => tie || past,
        "HALF_DOWN" => past,
        _ => past || (tie && odd),
    };
    if up {
        let mut at = digits.len();
        loop {
            if at == 0 {
                digits.insert(0, b'1');
                break;
            }
            at -= 1;
            if digits[at] == b'9' {
                digits[at] = b'0';
            } else {
                digits[at] += 1;
                break;
            }
        }
    }
    let point = digits.len() - places;
    let mut number = String::from_utf8(digits).expect("decimal digits");
    number.insert(point, '.');
    number.push('0');
    let y: f64 = number.parse().expect("a decimal number");
    // No negative zero, which a decimal has none of.
    Ok(Value::Float(if x < 0.0 && y != 0.0 { -y } else { y }))
}

/// `a || b || …`, left to right: two strings, or two lists, joined as `+` joins
/// them. A null on either side is null. Anything else is refused, as Neo4j
/// refuses it: `||` turns no number into text and adds no element to a list,
/// which `+` does.
fn concat_values(args: Vec<Value>) -> Result<Value, EvalError> {
    let mut parts = args.into_iter();
    let mut acc = parts.next().unwrap_or(Value::Null);
    for next in parts {
        acc = match (acc, next) {
            (Value::Null, _) | (_, Value::Null) => Value::Null,
            (l @ Value::Str(_), r @ Value::Str(_)) | (l @ Value::List(_), r @ Value::List(_)) => bin(BinOp::Add, l, r)?,
            (l, r) => {
                return Err(EvalError::Type {
                    what: "||".to_string(),
                    got: format!("{} and {}", l.type_name(), r.type_name()),
                });
            }
        };
    }
    Ok(acc)
}

/// Evaluate a long arithmetic chain left to right — the chain the parser
/// folded into one call (`Parser::fold`, read back by [`Expr::as_fold`]).
///
/// Every step goes through [`bin`] — the function an `Expr::Bin` node is
/// evaluated by — and each operand is evaluated when its step is reached, so
/// the fold IS the left-deep tree's evaluation, a step at a time: the same
/// overflow refusal, the same float rounding, the same string and list
/// concatenation, the same charge for what it builds — and, of two operands
/// that would each refuse, the same one refusing first. What it does not
/// have is the tree's depth: a loop, where the tree was a frame of the
/// evaluator per operator and overflowed the stack at 109 of them.
///
/// It returns from here, past everything the evaluator does to an ordinary
/// call's result. A call's result is charged to the list allowance as it
/// returns and measured for depth; each step of a chain has already charged
/// and measured what it built, so doing it again charged a concatenation
/// twice — twelve lists met the row budget at a smaller size than eleven —
/// and refused it in the name of a function no statement can write.
fn fold_chain(
    fold: crate::ast::Fold<'_>,
    scope: &Scope<'_>,
    hooks: Option<&dyn GraphHooks>,
) -> Result<Value, EvalError> {
    let mut acc = eval_inner(fold.first(), scope, hooks)?;
    for (op, operand) in fold.steps() {
        let operand = eval_inner(operand, scope, hooks)?;
        acc = bin(op, acc, operand)?;
    }
    Ok(acc)
}

/// What is left of an `AND` / `OR` chain once the operands read so far have
/// DECIDED it, and `e` — which holds a subquery somewhere — is what remains.
/// A call of `ai.text.embed` is skipped as a subquery is, and is meant with it
/// below ([`Expr::asks_the_graph`]): no text leaves for a row already decided.
///
/// The operands of `e` that hold a subquery are skipped: that is the point
/// (fix 53), and their value could no longer matter. Every OTHER operand is
/// still evaluated and still held to being a boolean, exactly as it is when
/// the chain is the left-deep tree it was written as — there, each operand is
/// the right side of a node of its own, and only a right side that holds a
/// subquery is ever skipped. In a BALANCED tree a scalar operand can share a
/// subtree with a subquery, and skipping the subtree whole skipped it too:
/// `true OR … OR EXISTS { … } OR (1/0 = 1)` raised a division by zero as ten
/// operands and returned `true` as twelve. Walking the subtree instead makes
/// the answer the same however the chain is grouped.
///
/// (So it is the same for a group the STATEMENT parenthesised: in
/// `a AND (b AND EXISTS { … })` with `a` false, `b` is evaluated, where the
/// group used to be skipped whole. Only a `b` that raises can tell.)
///
/// `places` counts the operands of a WHERE's AND chain as they are passed,
/// a skipped one included ([`eval_where_with`]); `None` for any other chain.
fn settle_decided(
    e: &Expr,
    and: bool,
    scope: &Scope<'_>,
    hooks: Option<&dyn GraphHooks>,
    places: Option<&std::cell::Cell<usize>>,
) -> Result<(), EvalError> {
    let (l, r) = match e {
        Expr::And(l, r) if and => (l, r),
        Expr::Or(l, r) if !and => (l, r),
        // The operand that holds the subquery, or asks for an embedding: skipped. Counted per operand,
        // which is what a node of the left-deep tree skips.
        _ => {
            if let Some(p) = places {
                p.set(p.get() + 1);
            }
            counted!("cypher.subquery operand skipped by a decided connective");
            return Ok(());
        }
    };
    for side in [l, r] {
        if side.asks_the_graph() {
            settle_decided(side, and, scope, hooks, places)?;
        } else {
            // Evaluated, as every scalar operand is, and the chain is
            // decided: an error of its value is hidden as beside any
            // deciding operand, and any other ends the statement
            // (`connective`, ledger L-2251).
            match operand(side, and, scope, hooks, places) {
                Ok(_) => {}
                Err(e) if hidden_by_a_deciding_operand(&e) => {
                    counted!("cypher.an operand's error was hidden by the operand that decided its connective");
                }
                Err(e) => return Err(e),
            }
        }
    }
    Ok(())
}

/// `l AND r` (`and`) and `l OR r`, DECIDED AS NEO4J DECIDES THEM (ledger
/// L-2251).
///
/// An operand that decides the connective, a False of an AND or a True of an
/// OR, decides it whatever the other operand does, an error it raises
/// included, and on either side: `false AND (1/0 > 0)` and `(1/0 > 0) AND
/// false` are false. A null decides nothing, so `null AND (1/0 > 0)` raises.
/// It is how a guard is written, `d <> 0 AND 10 / d > 5`, in either order of
/// its conjuncts; the evaluator raised for the row the guard rejects.
///
/// What is EVALUATED is as it was: both operands, left then right, a
/// subquery operand, or one that calls `ai.text.embed`, skipped once the left
/// has decided ([`settle_decided`]).
/// What changes is what an error does:
///
/// - an error of an operand's VALUE ([`hidden_by_a_deciding_operand`]) is
///   hidden where the other operand decides, and raised where it does not;
///   of two, the left's;
/// - any other error ends the statement where it is met, a decided chain or
///   not: an unknown parameter or function, a cancel, a budget, a subquery
///   with no graph to run on. A left operand that raises one leaves the
///   right unevaluated, and a right operand's is raised over a hidden left.
///
/// So the answer does not depend on how a chain is grouped: it is the
/// deciding value if any operand evaluated answers it, else the leftmost
/// error of a value, else the three-valued AND or OR. A literal that is no
/// boolean never reaches here ([`refuse_a_literal_that_is_no_boolean`]).
///
/// `places` counts a WHERE's AND chain's operands as they are passed
/// ([`eval_where_with`]); `None` for any other chain.
fn connective(
    l: &Expr,
    r: &Expr,
    and: bool,
    scope: &Scope<'_>,
    hooks: Option<&dyn GraphHooks>,
    places: Option<&std::cell::Cell<usize>>,
) -> Result<Truth, EvalError> {
    let decides = if and { Truth::False } else { Truth::True };
    let left = match operand(l, and, scope, hooks, places) {
        Err(e) if !hidden_by_a_deciding_operand(&e) => return Err(e),
        left => left,
    };
    if left == Ok(decides) && r.asks_the_graph() {
        settle_decided(r, and, scope, hooks, places)?;
        return Ok(decides);
    }
    match (left, operand(r, and, scope, hooks, places)) {
        (Ok(a), Ok(b)) => Ok(if and { a.and(b) } else { a.or(b) }),
        (Ok(a), Err(e)) if a == decides && hidden_by_a_deciding_operand(&e) => {
            counted!("cypher.an operand's error was hidden by the operand that decided its connective");
            Ok(decides)
        }
        (Err(_), Ok(b)) if b == decides => {
            counted!("cypher.an operand's error was hidden by the operand that decided its connective");
            Ok(decides)
        }
        (Ok(_), Err(e)) | (Err(e), Ok(_)) => Err(e),
        (Err(e), Err(later)) => Err(if hidden_by_a_deciding_operand(&later) { e } else { later }),
    }
}

/// One operand of an AND (`and`) or an OR chain, as a truth. An operand that
/// is the same connective is the chain going on, and is decided by
/// [`connective`] without its literals looked at again. Under `places` (a
/// WHERE's AND chain, [`eval_where_with`]) an operand is the chain's next,
/// and is evaluated with its place.
fn operand(
    e: &Expr,
    and: bool,
    scope: &Scope<'_>,
    hooks: Option<&dyn GraphHooks>,
    places: Option<&std::cell::Cell<usize>>,
) -> Result<Truth, EvalError> {
    match e {
        Expr::And(l, r) if and => connective(l, r, true, scope, hooks, places),
        Expr::Or(l, r) if !and => connective(l, r, false, scope, hooks, places),
        _ => {
            let v = match places {
                Some(p) => {
                    let at = p.get();
                    p.set(at + 1);
                    spine_operand(e, at, scope, hooks)?
                }
                None => eval_inner(e, scope, hooks)?,
            };
            truth_of(&v, if and { "AND" } else { "OR" })
        }
    }
}

/// Whether `e` is an error of an operand's VALUE, which an operand that
/// decides its connective hides ([`connective`]): a division by zero, an
/// overflow, a value of the wrong kind, a function its argument refuses, a
/// pattern that is no regular expression. Neo4j hides each of these, a type
/// error among them where the operand's type is not fixed where it is
/// written (`false AND xs[0]` over a list that holds a number is false).
///
/// Everything else is of the statement or of its running, and is hidden by
/// nothing: a name nothing binds, an aggregate where no value is, a function
/// this evaluator has not or cannot run here, an entity deleted, a cancel,
/// and the budgets.
fn hidden_by_a_deciding_operand(e: &EvalError) -> bool {
    e.is_of_a_value()
}

impl EvalError {
    /// Whether this is an error of a VALUE: a division by zero, an overflow,
    /// a value of the wrong kind, a function its argument refuses, a pattern
    /// that is no regular expression. The errors an operand that decides its
    /// connective hides (`connective`, in this module), and the one list: a reader
    /// outside this crate that must treat such an error as that operand does
    /// asks this, and keeps no list of its own (the graph's seed filter,
    /// ledger L-2284). Everything else is of the statement or of its
    /// running, and is hidden by nothing.
    pub fn is_of_a_value(&self) -> bool {
        matches!(
            self,
            EvalError::Type { .. }
                | EvalError::Overflow(_)
                | EvalError::DivisionByZero
                | EvalError::Regex { .. }
                | EvalError::Function { .. }
        )
    }
}

/// The refusal of `e` as `IN`'s right side where it is a literal that is no list: a number (negated or not), a
/// boolean, a string or a map written in the statement (ledger L-2644). The reference implementation refuses such a
/// statement before it runs (`RETURN 1 IN true`, scenario 42 of the openCypher TCK's List5, `InvalidArgumentType`), so it is
/// refused before anything of the `IN` is evaluated, on every road that takes the `IN` (the per-row evaluator, the
/// columns, the seeks). A value that is no list arriving any other way, a parameter's, a property's, a variable's, a
/// call's, is a list of that one value, as the reference takes it when the statement runs. `None` for any other
/// right side.
pub fn refuse_a_literal_that_is_no_list(e: &Expr) -> Option<EvalError> {
    let mut x = e;
    let mut negated = false;
    while let Expr::Neg(inner) = x {
        x = inner;
        negated = true;
    }
    let kind = match x {
        Expr::Int(_) => "an integer",
        Expr::Float(_) => "a float",
        Expr::Bool(_) if !negated => "a boolean",
        Expr::Str(_) if !negated => "a string",
        Expr::Map(_) if !negated => "a map",
        _ => return None,
    };
    Some(EvalError::Type {
        what: "IN".to_string(),
        got: format!("right side is {kind} written in the statement, which is no list"),
    })
}

/// Whether `e` is a Float written in the statement: a float literal, negated any number of times (`-1.1` is the
/// negation of `1.1`).
fn is_a_float_literal(e: &Expr) -> bool {
    let mut e = e;
    while let Expr::Neg(inner) = e {
        e = inner;
    }
    matches!(e, Expr::Float(_))
}

/// Refuse a FLOAT WRITTEN IN THE STATEMENT where a built-in wants an integer, before anything is evaluated (ledger
/// L-2365), with the words engram refused it in before a Float was taken there: `range(0, 1.5)`, `substring('ab',
/// 1.0)`, `left('ab', 2.0)`, `right('ab', 2.0)`.
///
/// Neo4j refuses such a statement before it runs (Type mismatch: expected Integer but was Float), and so does the
/// openCypher TCK (List11's "Fail on invalid argument types for `range()`"). Its run time takes a Float whose type it
/// cannot see, a parameter's or a property's, truncated, and so does engram (`integer_argument`).
///
/// A literal alone: a Float whose type the statement fixes another way (a variable bound to a literal, `toFloat()`,
/// arithmetic on a literal) Neo4j also refuses before it runs, and engram truncates (ledger L-2366). `None` for a
/// call this does not refuse.
pub fn refuse_a_float_literal_where_an_integer_is_wanted(name: &str, args: &[Expr]) -> Option<EvalError> {
    let (positions, detail): (&[usize], &dyn Fn(usize) -> &'static str) = match name {
        "range" => (&[0, 1, 2], &|i| if i == 2 { "step must be an integer" } else { "bounds must be integers" }),
        "substring" => (&[1, 2], &|i| if i == 1 { "start must be a non-negative integer" } else { "length must be a non-negative integer" }),
        "left" | "right" => (&[1], &|_| "takes (string, non-negative integer)"),
        _ => return None,
    };
    let at = positions.iter().copied().find(|&i| args.get(i).is_some_and(is_a_float_literal))?;
    Some(EvalError::Function {
        name: name.to_string(),
        detail: detail(at).to_string(),
    })
}

/// Refuse a LITERAL THAT IS NO BOOLEAN anywhere a boolean operator of this
/// chain takes an operand, before anything is evaluated (ledger L-2251).
///
/// `false AND 1` is a statement Neo4j refuses before it runs (Type mismatch:
/// expected Boolean but was Integer), whatever the other operand is, and it
/// is refused here with the words it always was, `type error in AND: got
/// integer`. Without this look the error of the value `1` would be one the
/// deciding `false` hides. The look goes through the operands that are
/// themselves AND, OR, XOR or NOT, so a literal under any of them is found
/// whichever operand is evaluated first and however the chain is grouped.
///
/// A literal alone: an operand whose kind a function or an operator fixes
/// (`false AND toInteger('1')`, which Neo4j also refuses before it runs) is
/// evaluated, and its value's error is hidden by a deciding operand as any
/// other is.
fn refuse_a_literal_that_is_no_boolean(operands: &[&Expr], what: &'static str) -> Result<(), EvalError> {
    for e in operands {
        let got = match e {
            Expr::Int(_) => "integer",
            Expr::Float(_) => "float",
            Expr::Str(_) => "string",
            Expr::List(_) => "list",
            Expr::Map(_) => "map",
            Expr::And(l, r) => {
                refuse_a_literal_that_is_no_boolean(&[&**l, &**r], "AND")?;
                continue;
            }
            Expr::Or(l, r) => {
                refuse_a_literal_that_is_no_boolean(&[&**l, &**r], "OR")?;
                continue;
            }
            Expr::Xor(l, r) => {
                refuse_a_literal_that_is_no_boolean(&[&**l, &**r], "XOR")?;
                continue;
            }
            Expr::Not(x) => {
                refuse_a_literal_that_is_no_boolean(&[&**x], "NOT")?;
                continue;
            }
            _ => continue,
        };
        return Err(EvalError::Type {
            what: what.to_string(),
            got: got.to_string(),
        });
    }
    Ok(())
}

/// As [`fold_chain`], over operands already evaluated: what the column-wise
/// evaluator applies per element (`apply_scalar_fn`), and what answers "is
/// this a function" for the fold's name. `args` is the operators, one
/// character each, then the operands in order.
fn fold_values(args: Vec<Value>) -> Result<Value, EvalError> {
    let malformed = || EvalError::Type {
        what: "a folded arithmetic chain".to_string(),
        got: "operands that do not match its operators".to_string(),
    };
    let mut args = args.into_iter();
    let Some(Value::Str(operators)) = args.next() else {
        return Err(malformed());
    };
    let mut operators = operators.chars();
    let mut acc = args.next().ok_or_else(malformed)?;
    for operand in args {
        let op = operators
            .next()
            .and_then(crate::stack::fold_operator_of)
            .ok_or_else(malformed)?;
        acc = bin(op, acc, operand)?;
    }
    if operators.next().is_some() {
        return Err(malformed());
    }
    Ok(acc)
}

// ─── Temporal semantics ─────────────────────────────────────────────────────

fn is_temporal(v: &Value) -> bool {
    matches!(
        v,
        Value::Date(_)
            | Value::Time { .. }
            | Value::LocalTime(_)
            | Value::DateTime { .. }
            | Value::LocalDateTime { .. }
            | Value::Duration { .. }
    )
}

/// [`temporal_bin_unheld`], its answer held to a temporal's bounds as every
/// built-in's is (`temporal::check`): refused past them, where it was handed
/// out, or had wrapped (ledger L-2784).
fn temporal_bin(op: BinOp, l: Value, r: Value) -> Result<Value, EvalError> {
    let out = temporal_bin_unheld(op, l, r)?;
    match crate::temporal::check(&out) {
        Ok(()) => Ok(out),
        Err(_) => Err(EvalError::Overflow("temporal arithmetic")),
    }
}

/// Temporal arithmetic: instant ± duration, duration ± duration,
/// duration × integer. Calendar components apply in LOCAL time (a month
/// added across a DST-free fixed offset is still a calendar month).
fn temporal_bin_unheld(op: BinOp, l: Value, r: Value) -> Result<Value, EvalError> {
    use Value::*;
    let type_err = |l: &Value, r: &Value| EvalError::Type {
        what: format!("{op:?}"),
        got: format!("{} vs {}", l.type_name(), r.type_name()),
    };
    match op {
        BinOp::Add => match (l, r) {
            (
                Duration {
                    months: ma,
                    days: da,
                    seconds: sa,
                    nanos: na,
                },
                Duration {
                    months: mb,
                    days: db,
                    seconds: sb,
                    nanos: nb,
                },
            ) => whole_duration(
                ma.checked_add(mb),
                da.checked_add(db),
                sa.checked_add(sb),
                i64::from(na) + i64::from(nb),
            ),
            (d @ Duration { .. }, t) if is_temporal(&t) => temporal_bin(BinOp::Add, t, d),
            (
                t,
                Duration {
                    months,
                    days,
                    seconds,
                    nanos,
                },
            ) if is_temporal(&t) => shift_temporal(t, months, days, seconds, i64::from(nanos)),
            (l, r) => Err(type_err(&l, &r)),
        },
        BinOp::Sub => match (l, r) {
            (
                Duration {
                    months: ma,
                    days: da,
                    seconds: sa,
                    nanos: na,
                },
                Duration {
                    months: mb,
                    days: db,
                    seconds: sb,
                    nanos: nb,
                },
            ) => whole_duration(
                ma.checked_sub(mb),
                da.checked_sub(db),
                sa.checked_sub(sb),
                i64::from(na) - i64::from(nb),
            ),
            (
                t,
                Duration {
                    months,
                    days,
                    seconds,
                    nanos,
                },
            ) if is_temporal(&t) => match (months.checked_neg(), days.checked_neg(), seconds.checked_neg()) {
                (Some(months), Some(days), Some(seconds)) => {
                    shift_temporal(t, months, days, seconds, -i64::from(nanos))
                }
                _ => Err(EvalError::Overflow("temporal arithmetic")),
            },
            (l, r) => Err(type_err(&l, &r)),
        },
        BinOp::Mul => match (l, r) {
            (
                Duration {
                    months,
                    days,
                    seconds,
                    nanos,
                },
                Int(k),
            )
            | (
                Int(k),
                Duration {
                    months,
                    days,
                    seconds,
                    nanos,
                },
            ) => {
                // The nanoseconds of a second, times any integer, pass i64.
                let spread = i128::from(nanos) * i128::from(k);
                let carried = i64::try_from(spread.div_euclid(1_000_000_000)).ok();
                whole_duration(
                    months.checked_mul(k),
                    days.checked_mul(k),
                    seconds.checked_mul(k).zip(carried).and_then(|(s, c)| s.checked_add(c)),
                    spread.rem_euclid(1_000_000_000) as i64,
                )
            }
            // A FRACTIONAL factor cascades (as construction does): keep the
            // integer months/days, spill the fractions through the average
            // Gregorian month / 86 400 s into days + seconds.
            (
                Duration {
                    months,
                    days,
                    seconds,
                    nanos,
                },
                Float(f),
            )
            | (
                Float(f),
                Duration {
                    months,
                    days,
                    seconds,
                    nanos,
                },
            ) => scale_duration(months, days, seconds, nanos, |x| x * f),
            (l, r) => Err(type_err(&l, &r)),
        },
        BinOp::Div => match (l, r) {
            (
                Duration {
                    months,
                    days,
                    seconds,
                    nanos,
                },
                Int(k),
            ) if k != 0 => scale_duration(months, days, seconds, nanos, |x| x / k as f64),
            (
                Duration {
                    months,
                    days,
                    seconds,
                    nanos,
                },
                Float(f),
            ) => scale_duration(months, days, seconds, nanos, |x| x / f),
            (l, r) => Err(type_err(&l, &r)),
        },
        _ => Err(type_err(&l, &r)),
    }
}

/// Scale a duration by a real factor, cascading fractional months (the AVERAGE
/// Gregorian month, 2 629 746 s) and fractional days (86 400 s) down into days
/// and seconds — the same rule `duration({…})` uses for fractional components.
///
/// `scale` is applied to each component as it is, so that a division divides:
/// times `1.0 / 49.0`, forty-nine months were 0.9999999999999999 of one, and
/// the month spilled into 30 days and ten hours. A result no component can
/// hold is refused, a division by 0.0 among them.
fn scale_duration(
    months: i64,
    days: i64,
    seconds: i64,
    nanos: i32,
    scale: impl Fn(f64) -> f64,
) -> Result<Value, EvalError> {
    let months_f = scale(months as f64);
    let days_f = scale(days as f64);
    let secs_f = scale(seconds as f64 + f64::from(nanos) / 1e9);
    // Short of i64's end by more than the fractions can carry on top.
    let held = |x: f64| x.abs() < 9.2e18;
    if !(held(months_f) && held(days_f) && held(secs_f)) {
        return Err(EvalError::Overflow("duration"));
    }
    let m = months_f.trunc() as i64;
    let d = days_f.trunc() as i64;
    let cascade = (months_f - m as f64) * 2_629_746.0 + (days_f - d as f64) * 86_400.0;
    let cd = (cascade / 86_400.0).trunc() as i64;
    let total = secs_f + (cascade - cd as f64 * 86_400.0);
    let s = total.trunc() as i64;
    let n = ((total - s as f64) * 1e9).round() as i64;
    Ok(norm_duration(m, d + cd, s, n))
}

/// The duration of whole components, each `None` where it passed i64: refused,
/// as an integer's overflow is, and never wrapped.
fn whole_duration(
    months: Option<i64>,
    days: Option<i64>,
    seconds: Option<i64>,
    nanos: i64,
) -> Result<Value, EvalError> {
    let seconds = seconds.and_then(|s| s.checked_add(nanos.div_euclid(1_000_000_000)));
    match (months, days, seconds) {
        (Some(months), Some(days), Some(seconds)) => {
            Ok(norm_duration(months, days, seconds, nanos.rem_euclid(1_000_000_000)))
        }
        _ => Err(EvalError::Overflow("duration")),
    }
}

/// Durations added up one after another, for `sum()` and `avg()`: each part by
/// itself, refused where one passes i64.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct DurationTotal {
    months: i64,
    days: i64,
    seconds: i64,
    nanos: i32,
    n: u64,
}

impl DurationTotal {
    /// Adds `v`. `Ok(false)`, and nothing added, where it is no duration.
    pub fn add(&mut self, v: &Value) -> Result<bool, EvalError> {
        if !matches!(v, Value::Duration { .. }) {
            return Ok(false);
        }
        let total = temporal_bin(BinOp::Add, self.sum(), v.clone())?;
        if let Value::Duration {
            months,
            days,
            seconds,
            nanos,
        } = total
        {
            *self = DurationTotal {
                months,
                days,
                seconds,
                nanos,
                n: self.n + 1,
            };
        }
        Ok(true)
    }

    /// What they come to: no time at all for none.
    pub fn sum(&self) -> Value {
        Value::Duration {
            months: self.months,
            days: self.days,
            seconds: self.seconds,
            nanos: self.nanos,
        }
    }

    /// Their sum divided by how many there are, as `/` divides one: null for
    /// none.
    pub fn mean(&self) -> Result<Value, EvalError> {
        match self.n {
            0 => Ok(Value::Null),
            1 => Ok(self.sum()),
            n => scale_duration(self.months, self.days, self.seconds, self.nanos, |x| x / n as f64),
        }
    }
}

fn norm_duration(months: i64, days: i64, seconds: i64, nanos: i64) -> Value {
    let seconds = seconds + nanos.div_euclid(1_000_000_000);
    let nanos = nanos.rem_euclid(1_000_000_000) as i32;
    Value::Duration {
        months,
        days,
        seconds,
        nanos,
    }
}

/// Shift an instant/date/time by a duration's components, each within the
/// bounds a duration has: no sum of months or of days below comes near i64's
/// end, and those of seconds and nanoseconds are taken in i128 or by the day.
fn shift_temporal(
    t: Value,
    months: i64,
    days: i64,
    seconds: i64,
    nanos: i64,
) -> Result<Value, EvalError> {
    use crate::temporal::{civil_from_days, days_from_civil};
    let add_months = |day0: i64, months: i64| -> i64 {
        if months == 0 {
            return day0;
        }
        let (y, m, d) = civil_from_days(day0);
        let total = y * 12 + i64::from(m) - 1 + months;
        let (ny, nm) = (total.div_euclid(12), total.rem_euclid(12) as u32 + 1);
        // Clamp the day into the target month (Jan 31 + 1 month = Feb 28/29).
        let next_month_start = if nm == 12 {
            days_from_civil(ny + 1, 1, 1)
        } else {
            days_from_civil(ny, nm + 1, 1)
        };
        let month_len = (next_month_start - days_from_civil(ny, nm, 1)) as u32;
        days_from_civil(ny, nm, d.min(month_len))
    };
    match t {
        Value::Date(day0) => {
            // A date has day accuracy: whole days in the duration's seconds count,
            // but the sub-day remainder is TRUNCATED toward zero — `div_euclid`
            // floors, so it wrongly pulls `date - duration` back a day when the
            // negated seconds are a fraction of a day (`-70 s / 86400` must be 0).
            let shifted = add_months(day0, months) + days + seconds / 86_400;
            Ok(Value::Date(shifted))
        }
        Value::LocalTime(n) => {
            // A clock goes round by the day: whole days of the seconds move
            // it nowhere, and as nanoseconds they would pass i64 after 292
            // years.
            let total = (n + seconds.rem_euclid(86_400) * 1_000_000_000 + nanos).rem_euclid(86_400_000_000_000);
            Ok(Value::LocalTime(total))
        }
        Value::Time {
            nanos: n,
            offset_seconds,
        } => {
            let total = (n + seconds.rem_euclid(86_400) * 1_000_000_000 + nanos).rem_euclid(86_400_000_000_000);
            Ok(Value::Time {
                nanos: total,
                offset_seconds,
            })
        }
        Value::LocalDateTime {
            epoch_seconds,
            nanos: n,
        } => {
            let (s2, n2) = shift_wall(
                epoch_seconds,
                n,
                0,
                months,
                days,
                seconds,
                nanos,
                &add_months,
            )?;
            Ok(Value::LocalDateTime {
                epoch_seconds: s2,
                nanos: n2,
            })
        }
        Value::DateTime {
            epoch_seconds,
            nanos: n,
            offset_seconds,
            zone,
        } => {
            if let Some(zone) = zone {
                return shift_in_zone(epoch_seconds, n, offset_seconds, zone, (months, days, seconds, nanos), &add_months);
            }
            let (s2, n2) = shift_wall(
                epoch_seconds,
                n,
                offset_seconds,
                months,
                days,
                seconds,
                nanos,
                &add_months,
            )?;
            Ok(Value::DateTime {
                epoch_seconds: s2,
                nanos: n2,
                offset_seconds,
                zone: None,
            })
        }
        other => Err(EvalError::Type {
            what: "temporal arithmetic".to_string(),
            got: other.type_name().to_string(),
        }),
    }
}

/// A datetime in a named zone, shifted: the months on its wall clock, then the
/// days on the one that gives, each then read in the zone again; the seconds
/// and nanoseconds on the instant. The order and the two time-lines are
/// Neo4j's (`DurationValue.addTo` over `ZonedDateTime.plus`).
fn shift_in_zone(
    instant: i64,
    sub_nanos: u32,
    offset: i32,
    zone: String,
    (months, days, seconds, nanos): (i64, i64, i64, i64),
    add_months: &dyn Fn(i64, i64) -> i64,
) -> Result<Value, EvalError> {
    let over = || EvalError::Overflow("temporal arithmetic");
    let (mut instant, mut offset) = (instant, offset);
    for (months, days) in [(months, 0), (0, days)] {
        if months == 0 && days == 0 {
            continue;
        }
        let local = i128::from(instant) + i128::from(offset);
        let day = i64::try_from(local.div_euclid(86_400)).map_err(|_| over())?;
        let wall = (i128::from(add_months(day, months)) + i128::from(days)) * 86_400 + local.rem_euclid(86_400);
        let wall = i64::try_from(wall).map_err(|_| over())?;
        // A zone the bundled table does not hold keeps the offset it came with.
        (instant, offset) = match zone_at_wall(&zone, wall, Some(offset)) {
            Some(at) => at,
            None => (wall.checked_sub(i64::from(offset)).ok_or_else(over)?, offset),
        };
    }
    let of_nanos = i64::from(sub_nanos) + nanos;
    let shifted = i128::from(instant) + i128::from(seconds) + i128::from(of_nanos.div_euclid(1_000_000_000));
    let epoch_seconds = i64::try_from(shifted).map_err(|_| over())?;
    Ok(Value::DateTime {
        epoch_seconds,
        nanos: of_nanos.rem_euclid(1_000_000_000) as u32,
        offset_seconds: zone_offset_at_instant(&zone, epoch_seconds).unwrap_or(offset),
        zone: Some(zone),
    })
}

#[allow(clippy::too_many_arguments)]
fn shift_wall(
    epoch_seconds: i64,
    sub_nanos: u32,
    offset: i32,
    months: i64,
    days: i64,
    seconds: i64,
    nanos: i64,
    add_months: &dyn Fn(i64, i64) -> i64,
) -> Result<(i64, u32), EvalError> {
    // Calendar components in LOCAL wall time; clock components as raw span.
    let local = epoch_seconds + i64::from(offset);
    let day0 = local.div_euclid(86_400);
    let tod = local.rem_euclid(86_400);
    let day1 = add_months(day0, months) + days;
    let mut total_nanos = i64::from(sub_nanos) + nanos;
    let shifted = i128::from(day1) * 86_400
        + i128::from(tod)
        + i128::from(seconds)
        + i128::from(total_nanos.div_euclid(1_000_000_000))
        - i128::from(offset);
    total_nanos = total_nanos.rem_euclid(1_000_000_000);
    match i64::try_from(shifted) {
        Ok(shifted) => Ok((shifted, total_nanos as u32)),
        Err(_) => Err(EvalError::Overflow("temporal arithmetic")),
    }
}

/// `value.key` — a map's entry, a node's or relationship's property, a
/// temporal's component, a point's coordinate or system.
fn prop_of(v: &Value, key: &str, hooks: Option<&dyn GraphHooks>) -> Result<Value, EvalError> {
    match v {
        Value::Null => Ok(Value::Null),
        // Read from the value its own namespace materialised. The hooks
        // belong to the graph the statement runs on, where this id names
        // something else.
        Value::Peer { value, .. } => prop_of(value, key, None),
        Value::Map(m) => Ok(m.get(key).cloned().unwrap_or(Value::Null)),
        Value::Node { id, props, .. } | Value::Rel { id, props, .. } => {
            let is_rel = matches!(v, Value::Rel { .. });
            if hooks.is_some_and(|h| h.is_deleted(*id, is_rel)) {
                return Err(EvalError::DeletedEntity);
            }
            Ok(props.get(key).cloned().unwrap_or(Value::Null))
        }
        Value::Date(_)
        | Value::Time { .. }
        | Value::LocalTime(_)
        | Value::DateTime { .. }
        | Value::LocalDateTime { .. }
        | Value::Duration { .. } => temporal_component(v, key),
        Value::Point(p) => Ok(p.component(key)),
        other => Err(EvalError::Type {
            what: format!("property access `.{key}`"),
            got: other.type_name().to_string(),
        }),
    }
}

fn temporal_component(t: &Value, key: &str) -> Result<Value, EvalError> {
    use crate::temporal::civil_from_days;
    let unknown = || EvalError::Function {
        name: format!(".{key}"),
        detail: format!("no such component on a {}", t.type_name()),
    };
    let date_parts = |days: i64| civil_from_days(days);
    let ymd_component = |days: i64, key: &str| -> Option<i64> {
        let (y, m, d) = date_parts(days);
        Some(match key {
            "year" => y,
            "month" => i64::from(m),
            "day" => i64::from(d),
            "quarter" => i64::from((m - 1) / 3 + 1),
            "week" => {
                // ISO week number, via the Thursday rule.
                let dow = (days + 3).rem_euclid(7); // 0 = Monday
                let thursday = days - dow + 3;
                let (ty, _, _) = date_parts(thursday);
                let jan1 = crate::temporal::days_from_civil(ty, 1, 1);
                (thursday - jan1) / 7 + 1
            }
            "dayOfWeek" | "weekDay" => (days + 3).rem_euclid(7) + 1, // 1 = Monday, Neo4j's rule
            "ordinalDay" => {
                let (y, _, _) = date_parts(days);
                days - crate::temporal::days_from_civil(y, 1, 1) + 1
            }
            "dayOfQuarter" => {
                let (y, m, _) = date_parts(days);
                let q_start_month = (m - 1) / 3 * 3 + 1;
                days - crate::temporal::days_from_civil(y, q_start_month, 1) + 1
            }
            "weekYear" => {
                let thursday = days - (days + 3).rem_euclid(7) + 3;
                date_parts(thursday).0
            }
            _ => return None,
        })
    };
    let tod_component = |nanos: i64, key: &str| -> Option<i64> {
        Some(match key {
            "hour" => nanos / 3_600_000_000_000,
            "minute" => (nanos / 60_000_000_000) % 60,
            "second" => (nanos / 1_000_000_000) % 60,
            "millisecond" => (nanos / 1_000_000) % 1_000,
            "microsecond" => (nanos / 1_000) % 1_000_000,
            "nanosecond" => nanos % 1_000_000_000,
            _ => return None,
        })
    };
    match t {
        Value::Date(days) => ymd_component(*days, key)
            .map(Value::Int)
            .ok_or_else(unknown),
        Value::LocalTime(nanos) => tod_component(*nanos, key)
            .map(Value::Int)
            .ok_or_else(unknown),
        Value::Time {
            nanos,
            offset_seconds,
        } => match key {
            "offsetSeconds" => Ok(Value::Int(i64::from(*offset_seconds))),
            "offsetMinutes" => Ok(Value::Int(i64::from(*offset_seconds) / 60)),
            // A time carries no NAMED zone, so `timezone` is its offset spelling.
            "offset" | "timezone" => {
                Ok(Value::Str(crate::temporal::format_offset(*offset_seconds)))
            }
            _ => tod_component(*nanos, key)
                .map(Value::Int)
                .ok_or_else(unknown),
        },
        Value::LocalDateTime {
            epoch_seconds,
            nanos,
        } => {
            let days = epoch_seconds.div_euclid(86_400);
            let tod = epoch_seconds.rem_euclid(86_400) * 1_000_000_000 + i64::from(*nanos);
            match key {
                "epochSeconds" => Ok(Value::Int(*epoch_seconds)),
                "epochMillis" => epoch_millis(*epoch_seconds, *nanos),
                _ => ymd_component(days, key)
                    .or_else(|| tod_component(tod, key))
                    .map(Value::Int)
                    .ok_or_else(unknown),
            }
        }
        Value::DateTime {
            epoch_seconds,
            nanos,
            offset_seconds,
            zone,
        } => {
            let local = epoch_seconds + i64::from(*offset_seconds);
            let days = local.div_euclid(86_400);
            let tod = local.rem_euclid(86_400) * 1_000_000_000 + i64::from(*nanos);
            match key {
                "epochSeconds" => Ok(Value::Int(*epoch_seconds)),
                "epochMillis" => epoch_millis(*epoch_seconds, *nanos),
                "offsetSeconds" => Ok(Value::Int(i64::from(*offset_seconds))),
                "offsetMinutes" => Ok(Value::Int(i64::from(*offset_seconds) / 60)),
                "offset" => Ok(Value::Str(crate::temporal::format_offset(*offset_seconds))),
                "timezone" => Ok(match zone {
                    Some(z) => Value::Str(z.clone()),
                    None => Value::Str(crate::temporal::format_offset(*offset_seconds)),
                }),
                _ => ymd_component(days, key)
                    .or_else(|| tod_component(tod, key))
                    .map(Value::Int)
                    .ok_or_else(unknown),
            }
        }
        Value::Duration {
            months,
            days,
            seconds,
            nanos,
        } => Ok(Value::Int(match key {
            "months" => *months,
            "years" => *months / 12,
            "monthsOfYear" => *months % 12,
            "quarters" => *months / 3,
            "quartersOfYear" => *months / 3 % 4,
            "monthsOfQuarter" => *months % 3,
            "days" => *days,
            "weeks" => *days / 7,
            "daysOfWeek" => *days % 7,
            "seconds" => *seconds,
            "hours" => *seconds / 3600,
            "hoursOfDay" => *seconds % 86_400 / 3600,
            "minutes" => *seconds / 60,
            "minutesOfHour" => *seconds / 60 % 60,
            "secondsOfMinute" => *seconds % 60,
            "milliseconds" => seconds.wrapping_mul(1_000).wrapping_add(i64::from(*nanos) / 1_000_000),
            "millisecondsOfSecond" => i64::from(*nanos) / 1_000_000,
            "microseconds" => seconds.wrapping_mul(1_000_000).wrapping_add(i64::from(*nanos) / 1_000),
            "microsecondsOfSecond" => i64::from(*nanos) / 1_000,
            "nanoseconds" => seconds.wrapping_mul(1_000_000_000).wrapping_add(i64::from(*nanos)),
            "nanosecondsOfSecond" => i64::from(*nanos),
            _ => return Err(unknown()),
        })),
        _ => Err(unknown()),
    }
}

/// The five point-temporal constructors.
/// The ISO-8601 week number (1..53) of an ordinal day.
/// An instant's milliseconds since 1970, or the refusal Neo4j gives ("long
/// overflow") where 64 bits do not hold them: a date-time within its years
/// can be past them.
fn epoch_millis(epoch_seconds: i64, nanos: u32) -> Result<Value, EvalError> {
    epoch_seconds
        .checked_mul(1_000)
        .and_then(|ms| ms.checked_add(i64::from(nanos) / 1_000_000))
        .map(Value::Int)
        .ok_or_else(|| EvalError::Function {
            name: ".epochMillis".to_string(),
            detail: "the instant's milliseconds since 1970 are past 64 bits".to_string(),
        })
}

/// Build a temporal from a component map: an optional base temporal
/// (`date`/`time`/`datetime`) supplies defaults, then the finest explicitly
/// present date-selector group (quarter, else month/day, else week, else
/// ordinal) and the time components override it. This is the openCypher
/// "create/select from a map" grammar (Temporal1 / Temporal3). Each field is
/// held to what a calendar and a clock have (`temporal::fields`).
fn temporal_map_construct(
    name: &str,
    m: &BTreeMap<String, Value>,
    zones: Option<&dyn crate::temporal::ZoneProvider>,
    // `true` for the projection constructors (`datetime({datetime: x, timezone})`
    // CONVERTS x to the new zone); `false` for a truncate's override map, where
    // the timezone REINTERPRETS the already-computed local value.
    convert: bool,
) -> Result<Value, EvalError> {
    use crate::temporal::{days_from_civil, parse_zone};
    let func_err = |detail: String| EvalError::Function {
        name: name.to_string(),
        detail,
    };
    let geti = |k: &str| -> Result<Option<i64>, EvalError> {
        match m.get(k) {
            None | Some(Value::Null) => Ok(None),
            Some(Value::Int(v)) => Ok(Some(*v)),
            Some(other) => Err(func_err(format!(
                "`{k}` must be an integer, got {}",
                other.type_name()
            ))),
        }
    };

    // A `date`/`datetime` base supplies date components; a `time`/`datetime`
    // base supplies the time-of-day and offset. The DATE always comes from the
    // date base (never the time base), so `{date: D, time: <datetime>}` keeps D's
    // date; the timezone convert/shift is applied AFTER date + tod are known.
    let base_dmy = m
        .get("date")
        .or_else(|| m.get("datetime"))
        .and_then(local_date_of);
    let base_days = base_dmy.map(|(y, mo, d)| days_from_civil(y, mo, d));
    let base_tod = m
        .get("time")
        .or_else(|| m.get("datetime"))
        .and_then(time_of_day_of);
    // Only a base that CARRIES a real offset (a `time`/`datetime`) is CONVERTED
    // (instant-preserving) by an explicit timezone; a local* base is re-interpreted
    // (its wall clock is kept). Deferring the decision lets a named-zone base be
    // re-resolved at the FINAL date — Stockholm is +02:00 on 1984-03-28.
    let base_has_offset = matches!(
        m.get("time").or_else(|| m.get("datetime")),
        Some(Value::Time { .. } | Value::DateTime { .. })
    );

    // ---- DATE ----
    let days = crate::temporal::fields::DateFields {
        year: geti("year")?,
        quarter: geti("quarter")?,
        day_of_quarter: geti("dayOfQuarter")?,
        month: geti("month")?,
        day: geti("day")?,
        week: geti("week")?,
        day_of_week: geti("dayOfWeek")?,
        ordinal_day: geti("ordinalDay")?,
    }
    .date_over(base_days)
    .map_err(func_err)?;

    // ---- TIME ----
    let (btod, boff) = base_tod.unwrap_or((0, 0));
    let tod_nanos = crate::temporal::fields::TimeFields {
        hour: geti("hour")?,
        minute: geti("minute")?,
        second: geti("second")?,
        millisecond: geti("millisecond")?,
        microsecond: geti("microsecond")?,
        nanosecond: geti("nanosecond")?,
    }
    .time_over(btod)
    .map_err(func_err)?;

    // ---- OFFSET / ZONE ----
    // The named zone follows the SAME base that supplies the time-of-day and
    // offset (`time`, else `datetime`): `{date: D, time: <zoned datetime>}` inherits
    // the time base's `[Europe/Stockholm]`. A localtime/localdatetime time base
    // carries no zone, so the result is unzoned even if the `date` base had one.
    let base_zone = match m.get("time").or_else(|| m.get("datetime")) {
        Some(Value::DateTime { zone, .. }) => zone.clone(),
        _ => None,
    };
    // Wall-clock seconds/sub-seconds of the value as constructed, before any convert.
    let local_secs = days * 86_400 + tod_nanos.div_euclid(1_000_000_000);
    let sub_nanos = tod_nanos.rem_euclid(1_000_000_000);
    // A named-zone base is re-resolved at the CONSTRUCTED date (DST depends on it);
    // a fixed-offset base keeps its stored offset. The base's own offset is
    // preferred, so a value built from another one is the same instant, in the
    // hour its zone has twice too.
    let (instant, boff) = base_zone
        .as_deref()
        .and_then(|z| wall_in_zone(z, local_secs, Some(boff), zones))
        .unwrap_or((local_secs - i64::from(boff), boff));
    let (instant, offset_seconds, zone, days, tod_nanos) = match m.get("timezone") {
        None => (instant, boff, base_zone, days, tod_nanos),
        Some(Value::Str(z)) => {
            // The instant is the base's when an offset-bearing one is converted.
            let kept = |o: i32| if convert && base_has_offset { instant } else { local_secs - i64::from(o) };
            let (instant, target_off, target_name) = match parse_zone(z) {
                Some((Some(o), _, "")) => (kept(o), o, None),
                // Written as an offset and refused as one: out of range, not
                // a zone to look up (which would answer that it needs tzdata).
                None if z.starts_with(['+', '-']) => {
                    return Err(func_err(format!(
                        "zone offset `{z}` is not in the range -18:00 to +18:00, with minutes and seconds under 60"
                    )));
                }
                _ => {
                    // By the instant when converting an offset-bearing base
                    // (we hold it); at the wall clock otherwise. An instant
                    // read as a wall clock is out by the offset, which near a
                    // change of clocks is another offset, and hours of them.
                    let (at, o) = if convert && base_has_offset {
                        zone_at_instant(z, instant, zones).map(|o| (instant, o))
                    } else {
                        wall_in_zone(z, local_secs, base_has_offset.then_some(boff), zones)
                    }
                    .ok_or_else(|| {
                        func_err(format!(
                            "zone `{z}` needs tzdata to resolve; give an explicit offset or install a ZoneProvider"
                        ))
                    })?;
                    (at, o, Some(z.clone()))
                }
            };
            if convert && base_has_offset {
                // CONVERT preserving the instant: shift the wall clock by the offset
                // difference, carrying the date across midnight.
                let shifted = instant + i64::from(target_off);
                (
                    instant,
                    target_off,
                    target_name,
                    shifted.div_euclid(86_400),
                    shifted.rem_euclid(86_400) * 1_000_000_000 + sub_nanos,
                )
            } else {
                // REINTERPRET: keep the wall clock, adopt the override's offset/zone.
                (instant, target_off, target_name, days, tod_nanos)
            }
        }
        Some(other) => {
            return Err(func_err(format!(
                "timezone must be a string, got {}",
                other.type_name()
            )));
        }
    };

    let local_seconds = days * 86_400 + tod_nanos.div_euclid(1_000_000_000);
    let nanos = tod_nanos.rem_euclid(1_000_000_000) as u32;
    Ok(match name {
        "date" => Value::Date(days),
        "localdatetime" => Value::LocalDateTime {
            epoch_seconds: local_seconds,
            nanos,
        },
        "datetime" => Value::DateTime {
            epoch_seconds: instant,
            nanos,
            offset_seconds,
            zone,
        },
        "time" => Value::Time {
            nanos: tod_nanos,
            offset_seconds,
        },
        "localtime" => Value::LocalTime(tod_nanos),
        _ => unreachable!("caller matched the name"),
    })
}

fn temporal_construct(
    name: &str,
    mut args: Vec<Value>,
    now_ms: Option<i64>,
    zones: Option<&dyn crate::temporal::ZoneProvider>,
) -> Result<Value, EvalError> {
    use crate::temporal::{parse_date, parse_time_of_day, parse_zone};
    let func_err = |detail: String| EvalError::Function {
        name: name.to_string(),
        detail,
    };
    if args.len() > 1 {
        return Err(func_err(format!(
            "takes 0 or 1 arguments, got {}",
            args.len()
        )));
    }
    // No argument: NOW, from the injected clock, in UTC.
    if args.is_empty() {
        let Some(ms) = now_ms else {
            return Err(func_err(
                "no wall clock is configured (time is injected, never ambient)".into(),
            ));
        };
        let epoch_seconds = ms.div_euclid(1_000);
        let nanos = (ms.rem_euclid(1_000) * 1_000_000) as u32;
        return Ok(match name {
            "date" => Value::Date(epoch_seconds.div_euclid(86_400)),
            "datetime" => Value::DateTime {
                epoch_seconds,
                nanos,
                offset_seconds: 0,
                zone: None,
            },
            "localdatetime" => Value::LocalDateTime {
                epoch_seconds,
                nanos,
            },
            "time" => Value::Time {
                nanos: epoch_seconds.rem_euclid(86_400) * 1_000_000_000 + i64::from(nanos),
                offset_seconds: 0,
            },
            "localtime" => Value::LocalTime(
                epoch_seconds.rem_euclid(86_400) * 1_000_000_000 + i64::from(nanos),
            ),
            _ => unreachable!("caller matched the name"),
        });
    }
    match args.pop().expect("one argument") {
        Value::Null => Ok(Value::Null),
        Value::Str(s) => match name {
            "date" => parse_date(&s)
                .map(Value::Date)
                .ok_or_else(|| func_err(format!("`{s}` is not an ISO date"))),
            "localtime" => match parse_time_of_day(&s) {
                Some((n, "")) => Ok(Value::LocalTime(n)),
                _ => Err(func_err(format!("`{s}` is not an ISO time"))),
            },
            "time" => {
                let (n, rest) = parse_time_of_day(&s)
                    .ok_or_else(|| func_err(format!("`{s}` is not an ISO time")))?;
                let (offset, _zone, rest) =
                    parse_zone(rest).ok_or_else(|| func_err(format!("`{s}` has a bad zone")))?;
                if !rest.is_empty() {
                    return Err(func_err(format!("trailing input in `{s}`")));
                }
                Ok(Value::Time {
                    nanos: n,
                    offset_seconds: offset.unwrap_or(0),
                })
            }
            "datetime" | "localdatetime" => {
                // A date-only string is midnight of that date — Neo4j reads
                // `datetime('2015-07-21')` as 2015-07-21T00:00:00Z. The
                // production port refused `datetime(coalesce(e.eventTime,
                // e.startAt))` over date-only values with `lacks a T`.
                let (days, tod, rest) = match s.find('T') {
                    Some(t_at) => {
                        let days = parse_date(&s[..t_at])
                            .ok_or_else(|| func_err(format!("`{s}` has a bad date part")))?;
                        let (tod, rest) = parse_time_of_day(&s[t_at + 1..])
                            .ok_or_else(|| func_err(format!("`{s}` has a bad time part")))?;
                        (days, tod, rest)
                    }
                    None => {
                        let days = parse_date(&s)
                            .ok_or_else(|| func_err(format!("`{s}` has a bad date part")))?;
                        (days, 0i64, "")
                    }
                };
                let (offset, zone, rest) =
                    parse_zone(rest).ok_or_else(|| func_err(format!("`{s}` has a bad zone")))?;
                if !rest.is_empty() {
                    return Err(func_err(format!("trailing input in `{s}`")));
                }
                let local_seconds = days * 86_400 + tod.div_euclid(1_000_000_000);
                let nanos = tod.rem_euclid(1_000_000_000) as u32;
                if name == "localdatetime" {
                    return Ok(Value::LocalDateTime {
                        epoch_seconds: local_seconds,
                        nanos,
                    });
                }
                // A NAMED zone without an offset would need tzdata to
                // resolve — refused by name, never guessed.
                // One beside an offset keeps the offset it was written with.
                let (epoch_seconds, offset_seconds) = match (offset, &zone) {
                    (Some(o), _) => (local_seconds - i64::from(o), o),
                    (None, None) => (local_seconds, 0),
                    (None, Some(z)) => wall_in_zone(z, local_seconds, None, zones)
                        .ok_or_else(|| func_err(format!(
                            "zone `{z}` needs tzdata to resolve; give an explicit offset or install a ZoneProvider"
                        )))?,
                };
                Ok(Value::DateTime {
                    epoch_seconds,
                    nanos,
                    offset_seconds,
                    zone,
                })
            }
            _ => unreachable!("caller matched the name"),
        },
        Value::Map(m) => {
            if m.contains_key("epochMillis") || m.contains_key("epochSeconds") {
                return datetime_from_epoch(name, &m, zones);
            }
            // NOW IN A ZONE (ledger L-2668): a map naming a timezone and
            // nothing else is the current instant there, as Neo4j documents
            // `date({timezone: …})` and its siblings: the injected clock's
            // instant, converted to the zone, and of the type asked for. It
            // was built from the map's fields alone, 1970-01-01 in the zone.
            // A map with no field, or a null timezone, is built as before.
            if m.len() == 1 && matches!(m.get("timezone"), Some(Value::Str(_))) {
                let now = temporal_construct("datetime", Vec::new(), now_ms, zones)?;
                let zoned = BTreeMap::from([("datetime".to_string(), now), ("timezone".to_string(), m["timezone"].clone())]);
                let here = temporal_map_construct("datetime", &zoned, zones, true)?;
                if name == "datetime" {
                    return Ok(here);
                }
                return temporal_map_construct(name, &BTreeMap::from([("datetime".to_string(), here)]), zones, true);
            }
            temporal_map_construct(name, &m, zones, true)
        }
        // The single-arg PROJECTION form `date(other)` / `time(other)` / … —
        // build from the source temporal as a base (its date, or its
        // time-of-day + offset), reusing the map grammar.
        v @ (Value::Date(_)
        | Value::Time { .. }
        | Value::LocalTime(_)
        | Value::DateTime { .. }
        | Value::LocalDateTime { .. }) => {
            let key = if local_date_of(&v).is_some() {
                "datetime"
            } else {
                "time"
            };
            let mut m = BTreeMap::new();
            m.insert(key.to_string(), v);
            temporal_map_construct(name, &m, zones, true)
        }
        other => Err(wrong_kind(name, "takes a string or map", other.type_name())),
    }
}

/// A DATE-TIME FROM AN INSTANT (ledger L-2272): `datetime({epochSeconds:
/// ..})` or `datetime({epochMillis: ..})`, with the rest of its map read.
///
/// The map was handed to the no-argument form with the epoch as its clock,
/// and every other key was dropped: `{epochSeconds: 1767258000, timezone:
/// 'Europe/Paris'}` answered "2026-01-01T09:00:00Z", where Neo4j answers
/// "2026-01-01T10:00:00+01:00[Europe/Paris]". As Neo4j reads one, measured:
///
/// - the INSTANT is the one epoch; both together are refused;
/// - the FRACTION is `millisecond`, `microsecond` and `nanosecond` when any
///   is given, and it replaces `epochMillis`'s own (`{epochMillis:
///   1767258000123, nanosecond: 5}` ends in `.000000005`);
/// - the OFFSET is `timezone`'s at the instant: an offset as written, a
///   zone's by [`zone_offset_at_instant`], which is exact inside a
///   transition's hour, and an embedder's provider after it;
/// - an epoch builds a DATETIME alone.
///
/// One difference is kept: Neo4j lets a calendar or clock field beside an
/// epoch override part of the instant (`{epochSeconds: 1767258000, year:
/// 2000}` is "2000-01-01T09:00:00Z" there). Here such a key is refused by
/// name.
fn datetime_from_epoch(
    name: &str,
    m: &BTreeMap<String, Value>,
    zones: Option<&dyn crate::temporal::ZoneProvider>,
) -> Result<Value, EvalError> {
    let func_err = |detail: String| EvalError::Function {
        name: name.to_string(),
        detail,
    };
    if name != "datetime" {
        return Err(func_err(
            "an epoch builds a datetime alone: `epochSeconds` and `epochMillis` are not supported here".to_string(),
        ));
    }
    let int = |key: &str| -> Result<Option<i64>, EvalError> {
        match m.get(key) {
            None => Ok(None),
            Some(Value::Int(i)) => Ok(Some(*i)),
            Some(other) => Err(func_err(format!("{key} must be an integer, got {}", other.type_name()))),
        }
    };
    let (epoch_seconds, of_the_epoch) = match (int("epochSeconds")?, int("epochMillis")?) {
        (Some(_), Some(_)) => return Err(func_err("epochMillis cannot be selected together with epochSeconds".to_string())),
        (Some(seconds), None) => (seconds, 0),
        (None, Some(millis)) => (millis.div_euclid(1_000), millis.rem_euclid(1_000) * 1_000_000),
        (None, None) => unreachable!("the caller found an epoch"),
    };
    // The fraction, when the map gives one: each key within its own unit,
    // and their sum within a second.
    let mut given: Option<i64> = None;
    for (key, unit, limit) in [("millisecond", 1_000_000, 1_000), ("microsecond", 1_000, 1_000_000), ("nanosecond", 1, 1_000_000_000)] {
        if let Some(v) = int(key)? {
            if !(0..limit).contains(&v) {
                return Err(func_err(format!("{key} is {v}: it is 0 to {}", limit - 1)));
            }
            given = Some(given.unwrap_or(0) + v * unit);
        }
    }
    let nanos = given.unwrap_or(of_the_epoch);
    if nanos >= 1_000_000_000 {
        return Err(func_err(format!("the fraction of a second is {nanos} nanoseconds: it is 0 to 999999999")));
    }
    if let Some(other) = m.keys().find(|k| !matches!(k.as_str(), "epochSeconds" | "epochMillis" | "millisecond" | "microsecond" | "nanosecond" | "timezone")) {
        return Err(func_err(format!(
            "`{other}` cannot be given beside an epoch: the epoch is the whole instant, and only `timezone` and the fraction of a second go with it"
        )));
    }
    let (offset_seconds, zone) = match m.get("timezone") {
        None => (0, None),
        Some(Value::Str(z)) => match crate::temporal::parse_zone(z) {
            Some((Some(offset), None, "")) => (offset, None),
            None if z.starts_with(['+', '-']) => {
                return Err(func_err(format!(
                    "zone offset `{z}` is not in the range -18:00 to +18:00, with minutes and seconds under 60"
                )));
            }
            _ => {
                // In the table's spelling, where the table holds the id
                // (ledger L-2271): `'America/New York'` is `America/New_York`
                // here, as it is in text and in the other maps.
                let z = zone_spelling(z).unwrap_or(z);
                match zone_at_instant(z, epoch_seconds, zones) {
                    Some(offset) => (offset, Some(z.to_string())),
                    None => {
                        return Err(func_err(format!(
                            "zone `{z}` needs tzdata to resolve; give an explicit offset or install a ZoneProvider"
                        )));
                    }
                }
            }
        },
        Some(other) => return Err(func_err(format!("timezone must be a string, got {}", other.type_name()))),
    };
    Ok(Value::DateTime {
        epoch_seconds,
        nanos: nanos as u32,
        offset_seconds,
        zone,
    })
}

/// THE ZONE RESOLUTION CHAIN of a wall clock, its instant and its offset:
/// `zone_at_wall`, whose fixed spellings go FIRST, so that no embedder can
/// redefine UTC by accident; then the built-in approximation, and an injected
/// provider, for a name the database somehow lacks.
pub(crate) fn wall_in_zone(
    zone: &str,
    local_seconds: i64,
    preferred: Option<i32>,
    zones: Option<&dyn crate::temporal::ZoneProvider>,
) -> Option<(i64, i32)> {
    use crate::temporal::ZoneProvider as _;
    zone_at_wall(zone, local_seconds, preferred).or_else(|| {
        // In the table's spelling, where the table holds the id (ledger L-2271).
        let zone = zone_spelling(zone).unwrap_or(zone);
        let offset = crate::temporal::IanaZones
            .resolve(zone, local_seconds)
            .or_else(|| zones.and_then(|p| p.resolve(zone, local_seconds)))?;
        Some((local_seconds.checked_sub(i64::from(offset))?, offset))
    })
}

/// THE TABLE'S SPELLING OF A ZONE'S ID (ledger L-2271), or `None` for an id
/// the table does not hold.
///
/// The bundled table matches an id without regard to case, so an id was
/// read however it was written and HELD as written: `[europe/paris]` and
/// `[Europe/Paris]` were two ids of one zone, to anything that compares an
/// id. Neo4j reads an id without regard to case too, and a space as an
/// underscore, and holds the table's spelling (measured:
/// `datetime('2026-01-01T10:00:00[europe/paris]')` is written
/// `[Europe/Paris]`). An alias is an id of its own and stays as it is
/// (`Asia/Calcutta` is not rewritten to `Asia/Kolkata`, there or here).
///
/// The table is the tz database compiled into the binary and the fixed
/// spellings of UTC: nothing is read from a file, and an id is never a
/// path.
///
/// A text longer than the table's longest id names no zone and is answered
/// `None` on its length alone: the fold below copies its argument, and the
/// Bolt decoder asks this of a client's string of any length.
pub fn zone_spelling(id: &str) -> Option<&'static str> {
    use std::collections::BTreeSet;
    type Table = (BTreeSet<&'static str>, BTreeMap<String, &'static str>, usize);
    static TABLE: std::sync::OnceLock<Table> = std::sync::OnceLock::new();
    /// The fixed spellings of UTC the engine reads beside the table's.
    const FIXED: [&str; 10] = ["UTC", "Etc/UTC", "Etc/Universal", "Universal", "Z", "UT", "GMT", "Etc/GMT", "Etc/GMT0", "GMT0"];
    let (exact, folded, longest) = TABLE.get_or_init(|| {
        let names = || tzdb::TZ_NAMES.iter().copied().chain(FIXED);
        (
            names().collect(),
            names().map(|name| (name.to_ascii_lowercase(), name)).collect(),
            names().map(str::len).max().unwrap_or(0),
        )
    });
    if id.len() > *longest {
        return None;
    }
    // As the table spells it: the usual case, and no allocation.
    exact.get(id).copied().or_else(|| folded.get(&id.to_ascii_lowercase().replace(' ', "_")).copied())
}

/// The version of the bundled tz database, `2026b`. A named zone's offset at
/// an instant is this version's, and a range index's file, which keeps it,
/// says the version and is built again under another.
pub const ZONE_TABLE_VERSION: &str = tzdb::VERSION;

/// THE UTC OFFSET OF A NAMED ZONE AT AN INSTANT, in UTC epoch seconds
/// (ledger L-2271): the fixed spellings, then the bundled tz database, asked
/// for the instant directly: an instant has one offset, where a wall clock
/// (`zone_at_wall`) may have two or none. `None` for an id neither knows. The lookup reads a
/// table compiled into the binary: an id is never a path, and no injected
/// provider is asked, so the Bolt decoder (which has no graph to ask) and a
/// value read from the store resolve alike.
pub fn zone_offset_at_instant(zone: &str, utc_seconds: i64) -> Option<i32> {
    use crate::temporal::ZoneProvider as _;
    if let Some(offset) = crate::temporal::FixedZones.resolve(zone, utc_seconds) {
        return Some(offset);
    }
    Some(tzdb::tz_by_name(zone)?.find_local_time_type(utc_seconds).ok()?.ut_offset())
}

/// [`zone_offset_at_instant`], and where the table does not hold the zone an
/// embedder's provider, which is asked by wall clock, so in two steps.
pub(crate) fn zone_at_instant(zone: &str, utc_seconds: i64, zones: Option<&dyn crate::temporal::ZoneProvider>) -> Option<i32> {
    let zone = zone_spelling(zone).unwrap_or(zone);
    zone_offset_at_instant(zone, utc_seconds).or_else(|| {
        let provider = zones?;
        let near = provider.resolve(zone, utc_seconds)?;
        provider.resolve(zone, utc_seconds.saturating_add(i64::from(near)))
    })
}

/// THE INSTANT AND THE OFFSET OF A WALL CLOCK IN A NAMED ZONE, from the fixed
/// spellings and the bundled table: `None` for a zone neither knows. By the
/// rule of `java.time.ZonedDateTime.ofLocal`, which Neo4j's datetimes are:
///
/// - a wall clock the zone has TWICE is at `preferred`, the offset it had
///   before, where that is one of the two; else at the earlier instant;
/// - one it SKIPS is later by what was skipped: the instant is as if the
///   clock had not changed, read at the offset after.
///
/// The offsets a day before and a day after are the two there can be: an
/// offset is under 18 hours, and no zone changes twice in two days but in a
/// few entries of a century ago, where the answer is still an instant at the
/// zone's own offset.
fn zone_at_wall(zone: &str, local: i64, preferred: Option<i32>) -> Option<(i64, i32)> {
    const DAY: i64 = 86_400;
    let zone = zone_spelling(zone)?;
    let before = zone_offset_at_instant(zone, local.saturating_sub(DAY))?;
    let after = zone_offset_at_instant(zone, local.saturating_add(DAY))?;
    let at = |offset: i32| {
        let instant = local.checked_sub(i64::from(offset))?;
        (zone_offset_at_instant(zone, instant)? == offset).then_some((instant, offset))
    };
    let first = before.max(after);
    if let Some(found) = preferred.and_then(at).or_else(|| at(first)).or_else(|| at(before.min(after))) {
        return Some(found);
    }
    let instant = local.checked_sub(i64::from(before))?;
    Some((instant, zone_offset_at_instant(zone, instant)?))
}

/// The element id of an entity read from namespace `ns`: `n:<ns>:<id>` or
/// `r:<ns>:<id>`, so a driver never mistakes it for the local entity of the
/// same id, whose element id is `n:<id>`. One in no graph has a negative id
/// and names no namespace ([`crate::made_up`]).
pub fn peer_element_id(ns: u32, value: &Value) -> String {
    if let Some(own) = crate::made_up::element_id(ns, value) {
        return own;
    }
    match value {
        Value::Rel { id, .. } => format!("r:{ns}:{id}"),
        Value::Node { id, .. } => format!("n:{ns}:{id}"),
        _ => format!("?:{ns}"),
    }
}

#[cfg(test)]
mod rand_state_tests {
    use super::{fresh_rand_state, rand_state_from};

    /// Two states of one process differ, whichever source gave them. The
    /// chance that two of the hundred drawn ones are alike is under 3 in 10^16.
    #[test]
    fn fresh_states_differ_and_none_is_zero() {
        let drawn: std::collections::BTreeSet<u64> = (0..100).map(|_| fresh_rand_state()).collect();
        assert_eq!(drawn.len(), 100, "two fresh states were alike");
        // the source failing, and giving the one state xorshift cannot leave
        let numbered: std::collections::BTreeSet<u64> =
            (0..1_000).map(|i| rand_state_from(if i % 2 == 0 { None } else { Some(0) })).collect();
        assert_eq!(numbered.len(), 1_000, "two numbered states were alike");
        assert!(!drawn.contains(&0) && !numbered.contains(&0));
        assert_eq!(rand_state_from(Some(7)), 7, "what the source gives is the state");
    }
}
