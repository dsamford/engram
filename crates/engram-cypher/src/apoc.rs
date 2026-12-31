//! The APOC functions of their arguments alone: `apoc.coll.*` and `apoc.map.*` here, `apoc.text.*` in [`text`] and
//! `apoc.util.sha256` in [`hash`], `apoc.number.format` in [`number`] and `apoc.date.*` in [`date`]. Those that read the graph are other Cypher under another name, in [`graph`],
//! and so are the procedures that write, in [`write`].
//!
//! Each answers as APOC 5.26 does, from its source, but where a line here says otherwise. They read no graph, no
//! file and no clock. What each builds is charged before it is built: [`builds`] says how much, and
//! `eval::call_charged` charges it.
//!
//! Three rules hold for all of them, where APOC follows Java:
//!
//! - A set keeps the FIRST of equal values, in the order they came. APOC's order is a hash's, and promises nothing.
//! - Values are equal in a set as they are for `DISTINCT`: a null is one value, `1` and `1.0` are one, a node is
//!   itself. A NaN equals nothing, so each stays.
//! - A map is a map: a node or a relationship in its place is refused, and `properties(n)` named.

pub(crate) mod date;
pub(crate) mod graph;
mod hash;
mod number;
mod text;
pub(crate) mod write;

use std::collections::{BTreeMap, BTreeSet};
use std::hash::{Hash, Hasher};

use crate::eval::EvalError;
use crate::value::{Truth, Value, VectorValue};

type Map = BTreeMap<String, Value>;

/// The items a function looks at between two looks at whether the statement was stopped.
const LOOKS_EVERY: usize = 1024;

/// The bytes of text counted as one value.
const TEXT_A_VALUE: usize = 64;

fn refused(name: &str, detail: impl Into<String>) -> EvalError {
    EvalError::Function { name: name.to_string(), detail: detail.into() }
}

/// `e`, raised in the function `name`, as that function's failure: whatever a
/// value did to it, a bad pattern or an overflow, is told by its name, as
/// Neo4j tells it. A stop, a want of memory and a name nobody has are not its.
pub(crate) fn failed(name: &str, e: EvalError) -> EvalError {
    match e {
        e @ EvalError::Function { .. } => e,
        e if e.is_of_a_value() => refused(name, e.to_string()),
        e => e,
    }
}

fn arguments(name: &str, args: &[Value], from: usize, to: usize) -> Result<(), EvalError> {
    if (from..=to).contains(&args.len()) {
        return Ok(());
    }
    let takes = if from == to { from.to_string() } else { format!("{from} to {to}") };
    Err(refused(name, format!("takes {takes} argument(s), got {}", args.len())))
}

fn go_on(at: usize) -> Result<(), EvalError> {
    if at.is_multiple_of(LOOKS_EVERY) && crate::cancel::cancel_requested() {
        return Err(EvalError::Cancelled);
    }
    Ok(())
}

/// The list an argument is; `None` for a null.
fn list<'a>(name: &str, v: &'a Value) -> Result<Option<&'a [Value]>, EvalError> {
    match v {
        Value::Null => Ok(None),
        Value::List(items) => Ok(Some(items)),
        other => Err(refused(name, format!("takes a list, got {}", other.type_name()))),
    }
}

/// The map an argument is; `None` for a null.
fn map<'a>(name: &str, v: &'a Value) -> Result<Option<&'a Map>, EvalError> {
    match v {
        Value::Null => Ok(None),
        Value::Map(m) => Ok(Some(m)),
        Value::Node { .. } | Value::Rel { .. } | Value::Peer { .. } => {
            Err(refused(name, format!("takes a map, got {}: hand it properties(…) of it", v.type_name())))
        }
        other => Err(refused(name, format!("takes a map, got {}", other.type_name()))),
    }
}

fn the_map<'a>(name: &str, v: &'a Value) -> Result<&'a Map, EvalError> {
    map(name, v)?.ok_or_else(|| refused(name, "takes a map, got null"))
}

fn key<'a>(name: &str, v: &'a Value) -> Result<&'a str, EvalError> {
    match v {
        Value::Str(s) => Ok(s),
        other => Err(refused(name, format!("takes a string for a key, got {}", other.type_name()))),
    }
}

fn flag(name: &str, v: Option<&Value>, default: bool) -> Result<bool, EvalError> {
    match v {
        None => Ok(default),
        Some(Value::Bool(b)) => Ok(*b),
        Some(other) => Err(refused(name, format!("takes a boolean, got {}", other.type_name()))),
    }
}

/// A value as the name of an entry: a string, or the text of a number or a boolean.
fn as_key(name: &str, v: &Value) -> Result<String, EvalError> {
    match v {
        Value::Str(s) => Ok(s.clone()),
        Value::Int(i) => Ok(i.to_string()),
        Value::Float(f) => Ok(crate::float_text(*f)),
        Value::Bool(b) => Ok(b.to_string()),
        other => Err(refused(name, format!("takes a string, a number or a boolean for a key, got {}", other.type_name()))),
    }
}

// ─── What a call builds ─────────────────────────────────────────────────────

/// What a copy of `v` holds of its own, in values: a list's elements are shared, a string's bytes and a map's
/// entries are not.
fn weight(v: &Value) -> usize {
    let entries = |m: &Map| {
        m.iter().fold(0usize, |n, (k, v)| n.saturating_add(1 + k.len() / TEXT_A_VALUE).saturating_add(weight(v)))
    };
    match v {
        Value::Str(s) => 1 + s.len() / TEXT_A_VALUE,
        Value::Map(m) => entries(m).saturating_add(1),
        Value::Node { props, .. } | Value::Rel { props, .. } => entries(props).saturating_add(1),
        Value::Peer { value, .. } => weight(value).saturating_add(1),
        _ => 1,
    }
}

fn weigh<'a>(items: impl IntoIterator<Item = &'a Value>) -> usize {
    items.into_iter().fold(0usize, |n, v| n.saturating_add(weight(v)))
}

/// What a call of `name` builds at the most, in values, to be charged before it builds: `None` for one that builds
/// a scalar, or that is refused for what is wrong with it.
///
/// An upper bound where the arguments decide how much is kept. The evaluation's account is settled at what the
/// answer holds as it returns.
pub(crate) fn builds(name: &str, vals: &[Value]) -> Option<usize> {
    if name.starts_with("apoc.text.") {
        return text::builds(name, vals);
    }
    if name == graph::ONLY {
        return Some(weigh(vals.iter().take(1)));
    }
    fn items(v: Option<&Value>) -> Option<&[Value]> {
        match v {
            Some(Value::List(l)) => Some(l),
            _ => None,
        }
    }
    let rest = |from: usize| weigh(vals.iter().skip(from));
    Some(match name {
        "apoc.coll.sort" | "apoc.coll.max" | "apoc.map.frompairs" | "apoc.map.mergelist" | "apoc.map.groupby" => {
            weigh(items(vals.first())?)
        }
        "apoc.coll.subtract" | "apoc.coll.intersection" => {
            let (a, b) = (items(vals.first())?, items(vals.get(1))?);
            weigh(a).saturating_add(b.len())
        }
        "apoc.coll.union" => weigh(items(vals.first())?).saturating_add(weigh(items(vals.get(1))?)),
        // An entry of two names and a count beside each value.
        "apoc.coll.frequencies" => {
            let a = items(vals.first())?;
            weigh(a).saturating_add(a.len().saturating_mul(4))
        }
        // A list of two beside each pair.
        "apoc.coll.zip" => {
            let (a, b) = (items(vals.first())?, items(vals.get(1))?);
            if a.is_empty() || b.is_empty() {
                return None;
            }
            weigh(a).saturating_add(weigh(b.iter().take(a.len()))).saturating_add(a.len().saturating_mul(2))
        }
        "apoc.coll.pairs" => {
            let a = items(vals.first())?;
            weigh(a).saturating_mul(2).saturating_add(a.len().saturating_mul(2))
        }
        "apoc.coll.flatten" => {
            let deep = matches!(vals.get(1), Some(Value::Bool(true)));
            items(vals.first())?.iter().fold(0usize, |n, v| n.saturating_add(flat_weight(v, deep)))
        }
        "apoc.map.fromlists" => weigh(items(vals.first())?).saturating_add(weigh(items(vals.get(1))?)),
        "apoc.map.merge" | "apoc.map.setkey" | "apoc.map.removekey" | "apoc.map.removekeys" => rest(0),
        // One value may be asked for many times over.
        "apoc.map.values" | "apoc.map.submap" => {
            let Some(Value::Map(m)) = vals.first() else {
                return None;
            };
            let held = |k: &Value| match k {
                Value::Str(k) => m.get(k).map_or(1, weight),
                _ => 1,
            };
            let keys = items(vals.get(1))?;
            keys.iter()
                .fold(0usize, |n, k| n.saturating_add(weight(k)).saturating_add(held(k)))
                .saturating_add(rest(2))
        }
        _ => return None,
    })
}

fn flat_weight(v: &Value, deep: bool) -> usize {
    match v {
        Value::List(l) if deep => l.iter().fold(0usize, |n, v| n.saturating_add(flat_weight(v, true))),
        Value::List(l) => weigh(l.iter()),
        other => weight(other),
    }
}

// ─── Sets ───────────────────────────────────────────────────────────────────

/// Whether two values are one in a set.
fn same(a: &Value, b: &Value) -> bool {
    match (a, b) {
        (Value::Null, Value::Null) => true,
        (Value::List(a), Value::List(b)) | (Value::Path(a), Value::Path(b)) => {
            a.len() == b.len() && a.iter().zip(b.iter()).all(|(a, b)| same(a, b))
        }
        (Value::Map(a), Value::Map(b)) => {
            a.len() == b.len() && a.iter().zip(b.iter()).all(|((ka, a), (kb, b))| ka == kb && same(a, b))
        }
        _ => a.eq3(b) == Truth::True,
    }
}

/// A float's bits, those of the two zeroes alike.
fn bits(f: f64) -> u64 {
    (f + 0.0).to_bits()
}

/// A number two values that are [`same`] share.
fn mark<H: Hasher>(v: &Value, h: &mut H) {
    match v {
        Value::Null => 0u8.hash(h),
        Value::Bool(b) => (1u8, b).hash(h),
        Value::Int(i) => (2u8, i).hash(h),
        // As the integer it equals (`Value::int_against_float`), both zeroes and a float past the integers' ends
        // among them.
        Value::Float(f) if *f == f.trunc() && *f >= i64::MIN as f64 && *f <= i64::MAX as f64 => (2u8, *f as i64).hash(h),
        Value::Float(f) => (3u8, f.to_bits()).hash(h),
        Value::Str(s) => (4u8, s).hash(h),
        Value::List(items) | Value::Path(items) => {
            (5u8, items.len()).hash(h);
            for v in items.iter() {
                mark(v, h);
            }
        }
        Value::Map(m) => {
            (6u8, m.len()).hash(h);
            for (k, v) in m {
                k.hash(h);
                mark(v, h);
            }
        }
        Value::Node { id, .. } => (7u8, id).hash(h),
        Value::Rel { id, .. } => (8u8, id).hash(h),
        Value::Peer { realm, ns, value } => {
            (9u8, realm, ns).hash(h);
            mark(value, h);
        }
        Value::Date(d) => (10u8, d).hash(h),
        Value::LocalTime(t) => (11u8, t).hash(h),
        Value::Time { nanos, offset_seconds } => (12u8, nanos, offset_seconds).hash(h),
        Value::DateTime { epoch_seconds, nanos, offset_seconds, zone } => {
            (13u8, epoch_seconds, nanos, offset_seconds, zone).hash(h);
        }
        Value::LocalDateTime { epoch_seconds, nanos } => (14u8, epoch_seconds, nanos).hash(h),
        Value::Duration { months, days, seconds, nanos } => (15u8, months, days, seconds, nanos).hash(h),
        Value::Point(p) => {
            (16u8, p.srid() as u32).hash(h);
            (bits(p.x()), bits(p.y()), p.z().map(bits)).hash(h);
        }
        // Its length and its first few: two vectors of a set seldom agree in them.
        Value::Vector(v) => {
            fn first<T: Copy, H: Hasher>(kind: u8, v: &[T], as_bits: fn(T) -> u64, h: &mut H) {
                (kind, v.len()).hash(h);
                v.iter().take(8).for_each(|x| as_bits(*x).hash(h));
            }
            match &**v {
                VectorValue::I8(v) => first(17, v, |x| x as u64, h),
                VectorValue::I16(v) => first(18, v, |x| x as u64, h),
                VectorValue::I32(v) => first(19, v, |x| x as u64, h),
                VectorValue::I64(v) => first(20, v, |x| x as u64, h),
                VectorValue::F32(v) => first(21, v, |x| bits(f64::from(x)), h),
                VectorValue::F64(v) => first(22, v, bits, h),
            }
        }
        Value::Sparse(v) => {
            (23u8, v.terms.len()).hash(h);
            v.terms.iter().take(8).for_each(|t| t.hash(h));
        }
        // Told apart by `same` alone, beyond its size.
        Value::Matrix(m) => (24u8, m.rows, m.dim).hash(h),
    }
}

/// The values of a list told apart, each by its place in it.
#[derive(Default)]
struct Told {
    places: BTreeMap<u64, Vec<usize>>,
}

impl Told {
    fn number(v: &Value) -> u64 {
        // The one with fixed keys: a statement run twice does the same.
        let mut h = std::collections::hash_map::DefaultHasher::new();
        mark(v, &mut h);
        h.finish()
    }

    /// Where a value the same as `v` stands in `of`.
    fn find(&self, of: &[Value], v: &Value) -> Result<Option<usize>, EvalError> {
        let Some(places) = self.places.get(&Told::number(v)) else {
            return Ok(None);
        };
        for (n, &at) in places.iter().enumerate() {
            go_on(n + 1)?;
            if same(&of[at], v) {
                return Ok(Some(at));
            }
        }
        Ok(None)
    }

    fn put(&mut self, v: &Value, at: usize) {
        self.places.entry(Told::number(v)).or_default().push(at);
    }
}

/// The first of each of `items`, added to `out`.
fn add_each_once(out: &mut Vec<Value>, told: &mut Told, items: &[Value]) -> Result<(), EvalError> {
    for (i, v) in items.iter().enumerate() {
        go_on(i)?;
        if told.find(out, v)?.is_none() {
            told.put(v, out.len());
            out.push(v.clone());
        }
    }
    Ok(())
}

/// The values of `a`, each once, that stand in `b`, or, `within` false, that don't.
fn kept_by(a: &[Value], b: &[Value], within: bool) -> Result<Value, EvalError> {
    let mut there = Told::default();
    for (i, v) in b.iter().enumerate() {
        go_on(i)?;
        if there.find(b, v)?.is_none() {
            there.put(v, i);
        }
    }
    let (mut out, mut told) = (Vec::new(), Told::default());
    for (i, v) in a.iter().enumerate() {
        go_on(i)?;
        if there.find(b, v)?.is_some() == within && told.find(&out, v)?.is_none() {
            told.put(v, out.len());
            out.push(v.clone());
        }
    }
    Ok(Value::List(out.into()))
}

// ─── Lists ──────────────────────────────────────────────────────────────────

fn sum_of(name: &str, items: &[Value]) -> Result<f64, EvalError> {
    let mut sum = 0.0;
    for (i, v) in items.iter().enumerate() {
        go_on(i)?;
        sum += match v {
            Value::Int(n) => *n as f64,
            Value::Float(f) => *f,
            other => return Err(refused(name, format!("takes a list of numbers, got {} in it", other.type_name()))),
        };
    }
    Ok(sum)
}

/// The kinds `apoc.coll.sort` orders, each only among its own.
fn sorts_as(v: &Value) -> Option<u8> {
    Some(match v {
        Value::Int(_) | Value::Float(_) => 0,
        Value::Str(_) => 1,
        Value::Bool(_) => 2,
        Value::Date(_) => 3,
        Value::Time { .. } => 4,
        Value::LocalTime(_) => 5,
        Value::DateTime { .. } => 6,
        Value::LocalDateTime { .. } => 7,
        _ => return None,
    })
}

fn sorted(name: &str, items: &[Value]) -> Result<Value, EvalError> {
    let mut kind = None;
    for (i, v) in items.iter().enumerate() {
        go_on(i)?;
        let this = sorts_as(v).ok_or_else(|| refused(name, format!("can't sort {}", v.type_name())))?;
        if *kind.get_or_insert(this) != this {
            return Err(refused(name, "takes a list of values of one type"));
        }
    }
    let mut out = items.to_vec();
    // Total for each kind: numbers by `number_order`, every other by a `<` that decides all pairs of its kind.
    out.sort_by(|a, b| {
        a.number_order(b).unwrap_or_else(|| {
            if a.lt3(b) == Truth::True {
                std::cmp::Ordering::Less
            } else if b.lt3(a) == Truth::True {
                std::cmp::Ordering::Greater
            } else {
                std::cmp::Ordering::Equal
            }
        })
    });
    Ok(Value::List(out.into()))
}

fn flatten(out: &mut Vec<Value>, items: &[Value], deep: bool) -> Result<(), EvalError> {
    for v in items {
        match v {
            Value::List(inner) if deep => flatten(out, inner, true)?,
            Value::List(inner) => {
                for v in inner.iter() {
                    go_on(out.len())?;
                    out.push(v.clone());
                }
            }
            other => {
                go_on(out.len())?;
                out.push(other.clone());
            }
        }
    }
    Ok(())
}

fn zip(a: &[Value], b: &[Value]) -> Result<Value, EvalError> {
    if a.is_empty() || b.is_empty() {
        return Ok(Value::List(Vec::new().into()));
    }
    let mut out = Vec::with_capacity(a.len());
    for (i, v) in a.iter().enumerate() {
        go_on(i)?;
        out.push(Value::List(vec![v.clone(), b.get(i).cloned().unwrap_or(Value::Null)].into()));
    }
    Ok(Value::List(out.into()))
}

fn frequencies(items: &[Value]) -> Result<Value, EvalError> {
    let (mut told, mut counts) = (Told::default(), Vec::<(usize, i64)>::new());
    // The place of each first one, to its place among the counts.
    let mut counted = BTreeMap::<usize, usize>::new();
    for (i, v) in items.iter().enumerate() {
        go_on(i)?;
        match told.find(items, v)? {
            Some(at) => counts[counted[&at]].1 += 1,
            None => {
                told.put(v, i);
                counted.insert(i, counts.len());
                counts.push((i, 1));
            }
        }
    }
    let entry = |(at, n): (usize, i64)| {
        Value::Map(Map::from([("item".to_string(), items[at].clone()), ("count".to_string(), Value::Int(n))]))
    };
    Ok(Value::List(counts.into_iter().map(entry).collect::<Vec<_>>().into()))
}

// ─── Maps ───────────────────────────────────────────────────────────────────

fn keys_of<'a>(name: &str, v: &'a Value) -> Result<Vec<&'a str>, EvalError> {
    let items = list(name, v)?.ok_or_else(|| refused(name, "takes a list of keys, got null"))?;
    let mut out = Vec::with_capacity(items.len());
    for (i, k) in items.iter().enumerate() {
        go_on(i)?;
        out.push(key(name, k)?);
    }
    Ok(out)
}

/// The entries of `m`, over those `out` holds of the same names.
fn put_all(out: &mut Map, m: &Map) -> Result<(), EvalError> {
    for (i, (k, v)) in m.iter().enumerate() {
        go_on(i)?;
        out.insert(k.clone(), v.clone());
    }
    Ok(())
}

/// `m` without `keys`; `deep`, the maps in it too, and the maps in its lists. A map or a list that held something
/// and is left empty by it goes, as APOC takes it out; so does one that was empty before.
///
/// `seen` counts what it looked at, at every depth.
fn without(m: &Map, keys: &BTreeSet<&str>, deep: bool, seen: &mut usize) -> Result<Map, EvalError> {
    let mut out = Map::new();
    for (k, v) in m {
        *seen += 1;
        go_on(*seen)?;
        if keys.contains(k.as_str()) {
            continue;
        }
        let kept = match v {
            Value::Map(m) if deep => Some(without(m, keys, true, seen)?).filter(|m| !m.is_empty()).map(Value::Map),
            Value::List(items) if deep => {
                let mut kept = Vec::with_capacity(items.len());
                for v in items.iter() {
                    *seen += 1;
                    go_on(*seen)?;
                    match v {
                        Value::Map(m) => {
                            let m = without(m, keys, true, seen)?;
                            if !m.is_empty() {
                                kept.push(Value::Map(m));
                            }
                        }
                        other => kept.push(other.clone()),
                    }
                }
                (!kept.is_empty()).then(|| Value::List(kept.into()))
            }
            other => Some(other.clone()),
        };
        if let Some(v) = kept {
            out.insert(k.clone(), v);
        }
    }
    Ok(out)
}

/// Whether a `config` map asks for `recursive`, as APOC reads a flag there: anything but null, false, 0 and the
/// words for them.
fn recursive(name: &str, config: Option<&Value>) -> Result<bool, EvalError> {
    let Some(m) = config.map(|c| map(name, c)).transpose()?.flatten() else {
        return Ok(false);
    };
    if let Some(k) = m.keys().find(|k| *k != "recursive") {
        return Err(refused(name, format!("has no option `{k}`: it takes `recursive`")));
    }
    Ok(match m.get("recursive") {
        None | Some(Value::Null | Value::Bool(false) | Value::Int(0)) => false,
        Some(Value::Str(s)) => !["", "false", "no", "0"].iter().any(|w| s.eq_ignore_ascii_case(w)),
        Some(Value::Float(f)) => *f as i64 != 0,
        Some(_) => true,
    })
}

fn submap(name: &str, args: &[Value]) -> Result<Value, EvalError> {
    let (Some(m), Some(_)) = (map(name, &args[0])?, list(name, &args[1])?) else {
        return Ok(Value::Null);
    };
    let defaults = args.get(2).map(|v| list(name, v)).transpose()?.flatten().unwrap_or_default();
    let fail = flag(name, args.get(3), true)?;
    let mut out = Map::new();
    for (i, k) in keys_of(name, &args[1])?.into_iter().enumerate() {
        go_on(i)?;
        let v = match (m.get(k), defaults.get(i)) {
            (Some(v), _) => v.clone(),
            (None, Some(d)) if !matches!(d, Value::Null) => d.clone(),
            // By its place: a key may come out of a value, and a refusal is written where the value may not be.
            _ if fail => {
                return Err(refused(name, format!("the map has no such key as the one at place {i}, and no default is given for it")));
            }
            _ => Value::Null,
        };
        out.insert(k.to_string(), v);
    }
    Ok(Value::Map(out))
}

/// The entries of a map a list names, those that are there; all of them where the list is null.
fn only(name: &str, args: &[Value]) -> Result<Value, EvalError> {
    let Some(m) = map(name, &args[0])? else {
        return Ok(Value::Null);
    };
    if matches!(args[1], Value::Null) {
        return Ok(args[0].clone());
    }
    let mut out = Map::new();
    for (i, k) in keys_of(name, &args[1])?.into_iter().enumerate() {
        go_on(i)?;
        if let Some(v) = m.get(k) {
            out.insert(k.to_string(), v.clone());
        }
    }
    Ok(Value::Map(out))
}

/// The function `name`, or `None` when this module has none of that name. Its arguments are counted before
/// anything else, so a call of none says whether there is one.
pub(crate) fn call(name: &str, args: &[Value], around: date::Around<'_>) -> Option<Result<Value, EvalError>> {
    let (from, to) = match name {
        "apoc.coll.max" | "apoc.coll.sum" | "apoc.coll.avg" | "apoc.coll.sort" | "apoc.coll.pairs"
        | "apoc.coll.frequencies" | "apoc.map.frompairs" | "apoc.map.mergelist" => (1, 1),
        "apoc.coll.contains" | "apoc.coll.indexof" | "apoc.coll.union" | "apoc.coll.intersection"
        | "apoc.coll.subtract" | "apoc.coll.zip" | "apoc.map.fromlists" | "apoc.map.merge" | "apoc.map.groupby" => (2, 2),
        "apoc.coll.flatten" => (1, 2),
        "apoc.map.setkey" => (3, 3),
        "apoc.map.removekey" | "apoc.map.removekeys" => (2, 3),
        "apoc.map.values" => (1, 3),
        "apoc.map.submap" => (2, 4),
        graph::ONLY => return Some(arguments(name, args, 2, 2).and_then(|()| only(name, args))),
        "apoc.number.format" => return Some(arguments(name, args, 1, 3).and_then(|()| number::format(name, args))),
        "apoc.date.format" => return Some(arguments(name, args, 1, 4).and_then(|()| date::format(name, args, around))),
        "apoc.date.parse" => return Some(arguments(name, args, 1, 4).and_then(|()| date::parse(name, args, around))),
        "apoc.util.sha256" => return Some(arguments(name, args, 1, 1).and_then(|()| hash::sha256(name, &args[0]))),
        _ => return text::call(name, args),
    };
    Some(arguments(name, args, from, to).and_then(|()| if name.starts_with("apoc.coll.") { coll(name, args) } else { maps(name, args) }))
}

fn coll(name: &str, args: &[Value]) -> Result<Value, EvalError> {
    let empty = || Value::List(Vec::new().into());
    let a = list(name, &args[0])?;
    Ok(match name {
        "apoc.coll.sum" => match a {
            None | Some([]) => Value::Null,
            Some(a) => Value::Float(sum_of(name, a)?),
        },
        "apoc.coll.avg" => match a {
            None | Some([]) => Value::Null,
            Some(a) => Value::Float(sum_of(name, a)? / a.len() as f64),
        },
        // Nulls are passed over. Two numbers are ordered as `max()` orders them, a NaN the greatest; a value `<`
        // can't put beside the best so far leaves it.
        "apoc.coll.max" => {
            let mut best = &Value::Null;
            for (i, v) in a.unwrap_or_default().iter().enumerate() {
                go_on(i)?;
                let above = matches!(best, Value::Null)
                    || best.number_order(v).map_or_else(|| best.lt3(v) == Truth::True, std::cmp::Ordering::is_lt);
                if above && !matches!(v, Value::Null) {
                    best = v;
                }
            }
            best.clone()
        }
        // A null is in no list, and at no place in one.
        "apoc.coll.contains" | "apoc.coll.indexof" => {
            let mut at = None;
            if !matches!(args[1], Value::Null) {
                for (i, v) in a.unwrap_or_default().iter().enumerate() {
                    go_on(i)?;
                    if same(v, &args[1]) {
                        at = Some(i);
                        break;
                    }
                }
            }
            if name == "apoc.coll.contains" { Value::Bool(at.is_some()) } else { Value::Int(at.map_or(-1, |i| i as i64)) }
        }
        "apoc.coll.sort" => a.map_or_else(|| Ok(empty()), |a| sorted(name, a))?,
        "apoc.coll.flatten" => {
            let deep = flag(name, args.get(1), false)?;
            let mut out = Vec::new();
            flatten(&mut out, a.unwrap_or_default(), deep)?;
            Value::List(out.into())
        }
        "apoc.coll.pairs" => match a {
            None => Value::Null,
            Some([]) => empty(),
            // The last has a null beside it, one alone too: APOC gives an empty list for a list of one.
            Some([_]) => empty(),
            Some(a) => zip(a, &a[1..])?,
        },
        "apoc.coll.frequencies" => frequencies(a.unwrap_or_default())?,
        "apoc.coll.zip" => match (a, list(name, &args[1])?) {
            (Some(a), Some(b)) => zip(a, b)?,
            _ => Value::Null,
        },
        "apoc.coll.union" => match (a, list(name, &args[1])?) {
            (None, _) => args[1].clone(),
            (_, None) => args[0].clone(),
            (Some(a), Some(b)) => {
                let (mut out, mut told) = (Vec::new(), Told::default());
                add_each_once(&mut out, &mut told, a)?;
                add_each_once(&mut out, &mut told, b)?;
                Value::List(out.into())
            }
        },
        "apoc.coll.intersection" => match (a, list(name, &args[1])?) {
            (Some(a), Some(b)) => kept_by(a, b, true)?,
            _ => empty(),
        },
        "apoc.coll.subtract" => match (a, list(name, &args[1])?) {
            (None, _) => Value::Null,
            (_, None) => args[0].clone(),
            (Some(a), Some(b)) => kept_by(a, b, false)?,
        },
        other => return Err(EvalError::UnknownFunction(other.to_string())),
    })
}

fn maps(name: &str, args: &[Value]) -> Result<Value, EvalError> {
    // The entries of each, a later one over an earlier.
    let joined = |parts: &[Option<&Map>]| {
        let mut out = Map::new();
        parts.iter().flatten().try_for_each(|m| put_all(&mut out, m)).map(|()| out)
    };
    Ok(Value::Map(match name {
        "apoc.map.frompairs" => {
            let pairs = list(name, &args[0])?.ok_or_else(|| refused(name, "takes a list of pairs, got null"))?;
            let mut out = Map::new();
            for (i, pair) in pairs.iter().enumerate() {
                go_on(i)?;
                let pair = list(name, pair)?.ok_or_else(|| refused(name, "takes a list of pairs, got null in it"))?;
                match pair {
                    [] | [Value::Null, ..] => {}
                    [k, rest @ ..] => {
                        out.insert(as_key(name, k)?, rest.first().cloned().unwrap_or(Value::Null));
                    }
                }
            }
            out
        }
        "apoc.map.fromlists" => match (list(name, &args[0])?, list(name, &args[1])?) {
            (Some(keys), Some(values)) if keys.len() == values.len() => {
                let mut out = Map::new();
                for (i, (k, v)) in keys.iter().zip(values).enumerate() {
                    go_on(i)?;
                    out.insert(key(name, k)?.to_string(), v.clone());
                }
                out
            }
            _ => return Err(refused(name, "takes two lists of one length, and no null")),
        },
        "apoc.map.merge" => joined(&[map(name, &args[0])?, map(name, &args[1])?])?,
        "apoc.map.mergelist" => {
            let mut out = Map::new();
            let items = list(name, &args[0])?.ok_or_else(|| refused(name, "takes a list of maps, got null"))?;
            for (i, m) in items.iter().enumerate() {
                go_on(i)?;
                put_all(&mut out, the_map(name, m)?)?;
            }
            out
        }
        "apoc.map.setkey" => {
            let mut out = joined(&[map(name, &args[0])?])?;
            if !matches!(args[1], Value::Null) {
                out.insert(key(name, &args[1])?.to_string(), args[2].clone());
            }
            out
        }
        // A key that isn't there leaves the map as it is, `recursive` or not: APOC looks no further.
        "apoc.map.removekey" => {
            let (m, gone) = (the_map(name, &args[0])?, key(name, &args[1])?);
            let deep = recursive(name, args.get(2))?;
            if m.contains_key(gone) { without(m, &BTreeSet::from([gone]), deep, &mut 0)? } else { joined(&[Some(m)])? }
        }
        "apoc.map.removekeys" => {
            let (m, keys) = (the_map(name, &args[0])?, keys_of(name, &args[1])?);
            without(m, &keys.into_iter().collect(), recursive(name, args.get(2))?, &mut 0)?
        }
        "apoc.map.submap" => return submap(name, args),
        "apoc.map.values" => {
            let mut out = Vec::new();
            let keys = match args.get(1) {
                None | Some(Value::Null) => Vec::new(),
                Some(v) => keys_of(name, v)?,
            };
            let nulls = flag(name, args.get(2), false)?;
            if !keys.is_empty() {
                let m = the_map(name, &args[0])?;
                for (i, k) in keys.iter().enumerate() {
                    go_on(i)?;
                    match m.get(*k) {
                        Some(v) => out.push(v.clone()),
                        None if nulls => out.push(Value::Null),
                        None => {}
                    }
                }
            }
            return Ok(Value::List(out.into()));
        }
        "apoc.map.groupby" => {
            let items = list(name, &args[0])?.ok_or_else(|| refused(name, "takes a list of maps, got null"))?;
            let by = key(name, &args[1])?;
            let mut out = Map::new();
            for (i, v) in items.iter().enumerate() {
                go_on(i)?;
                let held = match v {
                    Value::Node { .. } | Value::Rel { .. } | Value::Peer { .. } | Value::Map(_) => map(name, v)?,
                    // What is no map has no such key, and is passed over.
                    _ => None,
                };
                match held.and_then(|m| m.get(by)) {
                    None | Some(Value::Null) => {}
                    Some(k) => {
                        out.insert(as_key(name, k)?, v.clone());
                    }
                }
            }
            out
        }
        other => return Err(EvalError::UnknownFunction(other.to_string())),
    }))
}
