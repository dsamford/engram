//! Type predicates (ledger L-2359): Neo4j 5's `x IS :: T`, `x IS NOT :: T` and `x :: T`.
//!
//! The parser reads a type after `::` with `parse_type` and leaves the predicate as a call of the internal function
//! [`TYPE_PREDICATE`] on the value and the type's canonical text ([`TypeSpec::canonical`]). The evaluator reads that
//! text back with the same grammar ([`TypeSpec::from_text`]) and answers [`TypeSpec::admits`]. One grammar, two word
//! sources (`Words`): the parser's tokens and the canonical text.
//!
//! The types are Neo4j's, with its synonyms: ANY (ANY VALUE), NOTHING, NULL, BOOLEAN (BOOL), STRING (VARCHAR),
//! INTEGER (INT, SIGNED INTEGER, INTEGER64, INT64), FLOAT (FLOAT64), DATE, LOCAL TIME (TIME WITHOUT TIME ZONE), ZONED
//! TIME (TIME WITH TIME ZONE), LOCAL DATETIME (TIMESTAMP WITHOUT TIME ZONE), ZONED DATETIME (TIMESTAMP WITH TIME ZONE),
//! DURATION, POINT, NODE (ANY NODE, VERTEX, ANY VERTEX), RELATIONSHIP (ANY RELATIONSHIP, EDGE, ANY EDGE), MAP (ANY
//! MAP), PATH (ANY PATH), PROPERTY VALUE (ANY PROPERTY VALUE), `LIST<T>` (`ARRAY<T>`), and engram's own VECTOR, MATRIX
//! and SPARSE VECTOR (as `valueType()` names them). A union is `A | B` or `ANY<A | B>`; `NOT NULL` after a type excludes
//! null. Every type without NOT NULL admits null, except NOTHING; `NULL` admits null alone.

use crate::value::Value;

pub mod constraint;

/// The internal function a type predicate is left as: `TYPE_PREDICATE(value, 'canonical type')`.
pub const TYPE_PREDICATE: &str = "__type_predicate";

/// What a member of a type names.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Base {
    Any,
    Nothing,
    Null,
    /// A kind by its rank in `valueType()`'s order (crate::eval::member_rank).
    Kind(u8, &'static str),
    PropertyValue,
    List(Box<TypeSpec>),
}

/// One member of a (possibly union) type, and whether it excludes null.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Member {
    base: Base,
    not_null: bool,
}

/// A type predicate's type: a union of members.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TypeSpec {
    members: Vec<Member>,
}

/// A word or a symbol of a type, from either source.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Word {
    /// A name, upper-cased.
    Name(String),
    /// `<`, `>` or `|`.
    Sym(char),
}

/// A source of a type's words.
pub(crate) trait Words {
    /// The word `n` ahead, `None` past the type's words.
    fn peek(&self, n: usize) -> Option<Word>;
    /// Take the next word.
    fn bump(&mut self);
}

fn is_name<W: Words>(w: &W, n: usize, name: &str) -> bool {
    matches!(w.peek(n), Some(Word::Name(s)) if s == name)
}

fn eat_name<W: Words>(w: &mut W, name: &str) -> bool {
    if is_name(w, 0, name) {
        w.bump();
        true
    } else {
        false
    }
}

fn eat_sym<W: Words>(w: &mut W, c: char) -> bool {
    if w.peek(0) == Some(Word::Sym(c)) {
        w.bump();
        true
    } else {
        false
    }
}

const BOOLEAN: Base = Base::Kind(1, "BOOLEAN");
const STRING: Base = Base::Kind(2, "STRING");
const INTEGER: Base = Base::Kind(3, "INTEGER");
const FLOAT: Base = Base::Kind(4, "FLOAT");
const DATE: Base = Base::Kind(5, "DATE");
const LOCAL_TIME: Base = Base::Kind(6, "LOCAL TIME");
const ZONED_TIME: Base = Base::Kind(7, "ZONED TIME");
const LOCAL_DATETIME: Base = Base::Kind(8, "LOCAL DATETIME");
const ZONED_DATETIME: Base = Base::Kind(9, "ZONED DATETIME");
const DURATION: Base = Base::Kind(10, "DURATION");
const POINT: Base = Base::Kind(11, "POINT");
const NODE: Base = Base::Kind(12, "NODE");
const RELATIONSHIP: Base = Base::Kind(13, "RELATIONSHIP");
const VECTOR: Base = Base::Kind(14, "VECTOR");
const MATRIX: Base = Base::Kind(15, "MATRIX");
const SPARSE_VECTOR: Base = Base::Kind(16, "SPARSE VECTOR");
const MAP: Base = Base::Kind(20, "MAP");
const PATH: Base = Base::Kind(22, "PATH");

/// How deep a type may stand in others, `LIST<…>` and `ANY<…>` alike: as deep as an expression may
/// ([`crate::parser::MAX_EXPR_DEPTH`]). The grammar, the canonical text, the test of a value and the drop of a type each
/// recurse once a level.
const MAX_TYPE_DEPTH: u32 = 64;

/// A type, its union members separated by `|`.
pub(crate) fn parse_type<W: Words>(w: &mut W) -> Result<TypeSpec, String> {
    type_at(w, 0)
}

/// A type that stands in `depth` others.
fn type_at<W: Words>(w: &mut W, depth: u32) -> Result<TypeSpec, String> {
    if depth > MAX_TYPE_DEPTH {
        return Err(format!("a type nested no more than {MAX_TYPE_DEPTH} deep"));
    }
    let mut members = Vec::new();
    loop {
        members.extend(member(w, depth)?);
        if !eat_sym(w, '|') {
            break;
        }
    }
    Ok(TypeSpec { members })
}

/// One member, or the members of an `ANY<…>` union, with its `NOT NULL`.
fn member<W: Words>(w: &mut W, depth: u32) -> Result<Vec<Member>, String> {
    if is_name(w, 0, "ANY") && w.peek(1) == Some(Word::Sym('<')) {
        w.bump();
        w.bump();
        let inner = type_at(w, depth + 1)?;
        if !eat_sym(w, '>') {
            return Err("`>` to close ANY<".into());
        }
        let not_null = not_null(w);
        return Ok(inner
            .members
            .into_iter()
            .map(|m| Member { not_null: m.not_null || not_null, ..m })
            .collect());
    }
    let base = base(w, depth)?;
    let not_null = not_null(w);
    Ok(vec![Member { base, not_null }])
}

/// `NOT NULL` after a type.
fn not_null<W: Words>(w: &mut W) -> bool {
    if is_name(w, 0, "NOT") && is_name(w, 1, "NULL") {
        w.bump();
        w.bump();
        true
    } else {
        false
    }
}

fn base<W: Words>(w: &mut W, depth: u32) -> Result<Base, String> {
    let Some(Word::Name(first)) = w.peek(0) else {
        return Err("a type after `::`".into());
    };
    w.bump();
    let base = match first.as_str() {
        "ANY" => {
            if eat_name(w, "NODE") || eat_name(w, "VERTEX") {
                NODE
            } else if eat_name(w, "RELATIONSHIP") || eat_name(w, "EDGE") {
                RELATIONSHIP
            } else if eat_name(w, "MAP") {
                MAP
            } else if eat_name(w, "PATH") {
                PATH
            } else if is_name(w, 0, "PROPERTY") && is_name(w, 1, "VALUE") {
                w.bump();
                w.bump();
                Base::PropertyValue
            } else {
                eat_name(w, "VALUE");
                Base::Any
            }
        }
        "NOTHING" => Base::Nothing,
        "NULL" => Base::Null,
        "BOOLEAN" | "BOOL" => BOOLEAN,
        "STRING" | "VARCHAR" => STRING,
        "INTEGER" | "INT" | "INTEGER64" | "INT64" => INTEGER,
        "SIGNED" => {
            if !eat_name(w, "INTEGER") {
                return Err("INTEGER after SIGNED".into());
            }
            INTEGER
        }
        "FLOAT" | "FLOAT64" => FLOAT,
        "DATE" => DATE,
        "LOCAL" => {
            if eat_name(w, "TIME") {
                LOCAL_TIME
            } else if eat_name(w, "DATETIME") {
                LOCAL_DATETIME
            } else {
                return Err("TIME or DATETIME after LOCAL".into());
            }
        }
        "ZONED" => {
            if eat_name(w, "TIME") {
                ZONED_TIME
            } else if eat_name(w, "DATETIME") {
                ZONED_DATETIME
            } else {
                return Err("TIME or DATETIME after ZONED".into());
            }
        }
        "TIME" | "TIMESTAMP" => {
            let zoned = if eat_name(w, "WITH") {
                true
            } else if eat_name(w, "WITHOUT") {
                false
            } else {
                return Err(format!("WITH or WITHOUT TIME ZONE after {first}"));
            };
            if !(eat_name(w, "TIME") && eat_name(w, "ZONE")) {
                return Err("TIME ZONE".into());
            }
            match (first.as_str(), zoned) {
                ("TIME", true) => ZONED_TIME,
                ("TIME", false) => LOCAL_TIME,
                (_, true) => ZONED_DATETIME,
                (_, false) => LOCAL_DATETIME,
            }
        }
        "DURATION" => DURATION,
        "POINT" => POINT,
        "NODE" | "VERTEX" => NODE,
        "RELATIONSHIP" | "EDGE" => RELATIONSHIP,
        "VECTOR" => VECTOR,
        "MATRIX" => MATRIX,
        "SPARSE" => {
            if !eat_name(w, "VECTOR") {
                return Err("VECTOR after SPARSE".into());
            }
            SPARSE_VECTOR
        }
        "MAP" => MAP,
        "PATH" => PATH,
        "PROPERTY" => {
            if !eat_name(w, "VALUE") {
                return Err("VALUE after PROPERTY".into());
            }
            Base::PropertyValue
        }
        "LIST" | "ARRAY" => {
            if !eat_sym(w, '<') {
                return Err(format!("`<` after {first}"));
            }
            let inner = type_at(w, depth + 1)?;
            if !eat_sym(w, '>') {
                return Err(format!("`>` to close {first}<"));
            }
            Base::List(Box::new(inner))
        }
        other => return Err(format!("a type, not `{other}`")),
    };
    Ok(base)
}

/// Canonical text's words: names and the three symbols.
struct TextWords {
    words: Vec<Word>,
    at: usize,
}

impl Words for TextWords {
    fn peek(&self, n: usize) -> Option<Word> {
        self.words.get(self.at + n).cloned()
    }
    fn bump(&mut self) {
        self.at += 1;
    }
}

impl TypeSpec {
    /// The canonical text of this type, as the parser leaves it for the evaluator.
    pub fn canonical(&self) -> String {
        self.members
            .iter()
            .map(|m| {
                let base = match &m.base {
                    Base::Any => "ANY".to_string(),
                    Base::Nothing => "NOTHING".to_string(),
                    Base::Null => "NULL".to_string(),
                    Base::Kind(_, name) => (*name).to_string(),
                    Base::PropertyValue => "PROPERTY VALUE".to_string(),
                    Base::List(inner) => format!("LIST<{}>", inner.canonical()),
                };
                if m.not_null { format!("{base} NOT NULL") } else { base }
            })
            .collect::<Vec<_>>()
            .join(" | ")
    }

    /// A type from its canonical text (or any text the grammar reads).
    pub fn from_text(text: &str) -> Result<TypeSpec, String> {
        let mut words = Vec::new();
        let mut name = String::new();
        for c in text.chars() {
            if c.is_ascii_alphanumeric() || c == '_' {
                name.push(c.to_ascii_uppercase());
                continue;
            }
            if !name.is_empty() {
                words.push(Word::Name(std::mem::take(&mut name)));
            }
            match c {
                '<' | '>' | '|' => words.push(Word::Sym(c)),
                c if c.is_whitespace() => {}
                other => return Err(format!("`{other}` in a type")),
            }
        }
        if !name.is_empty() {
            words.push(Word::Name(name));
        }
        let mut w = TextWords { words, at: 0 };
        let spec = parse_type(&mut w)?;
        if w.at != w.words.len() {
            return Err("text after the type".into());
        }
        Ok(spec)
    }

    /// Whether `v` is of this type.
    pub fn admits(&self, v: &Value) -> bool {
        let v = match v {
            Value::Peer { value, .. } => value.as_ref(),
            other => other,
        };
        if matches!(v, Value::Null) {
            return self.members.iter().any(|m| !m.not_null && m.base != Base::Nothing);
        }
        self.members.iter().any(|m| base_admits(&m.base, v))
    }
}

/// Whether a value that is not null is of `base`.
fn base_admits(base: &Base, v: &Value) -> bool {
    match base {
        Base::Any => true,
        Base::Nothing | Base::Null => false,
        Base::Kind(rank, _) => crate::eval::member_rank(v) == Some(*rank),
        Base::PropertyValue => property_value(v),
        Base::List(inner) => match v {
            Value::List(items) => items.iter().all(|x| inner.admits(x)),
            _ => false,
        },
    }
}

/// Whether a value can be stored as a property: a boolean, string, number, temporal value, duration or point, or a
/// list of one such kind with no null in it.
fn property_value(v: &Value) -> bool {
    let scalar = |v: &Value| crate::eval::member_rank(v).filter(|r| (1..=11).contains(r));
    match v {
        Value::List(items) => {
            let mut kind = None;
            items.iter().all(|x| match scalar(x) {
                Some(r) if kind.is_none_or(|k| k == r) => {
                    kind = Some(r);
                    true
                }
                _ => false,
            })
        }
        other => scalar(other).is_some(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;

    fn t(s: &str) -> TypeSpec {
        TypeSpec::from_text(s).unwrap_or_else(|e| panic!("{s}: {e}"))
    }

    #[test]
    fn synonyms_name_one_type_and_print_canonically() {
        for (written, canonical) in [
            ("INT", "INTEGER"),
            ("signed integer", "INTEGER"),
            ("BOOL", "BOOLEAN"),
            ("VARCHAR", "STRING"),
            ("TIMESTAMP WITH TIME ZONE", "ZONED DATETIME"),
            ("TIME WITHOUT TIME ZONE", "LOCAL TIME"),
            ("ANY NODE", "NODE"),
            ("EDGE", "RELATIONSHIP"),
            ("ARRAY<INT NOT NULL>", "LIST<INTEGER NOT NULL>"),
            ("ANY<INTEGER | STRING> NOT NULL", "INTEGER NOT NULL | STRING NOT NULL"),
            ("ANY VALUE", "ANY"),
            ("ANY PROPERTY VALUE", "PROPERTY VALUE"),
            ("LIST<LIST<ANY>>", "LIST<LIST<ANY>>"),
        ] {
            assert_eq!(t(written).canonical(), canonical, "{written}");
            assert_eq!(t(canonical).canonical(), canonical, "{canonical} reads back as itself");
        }
    }

    #[test]
    fn values_are_admitted_as_neo4j_admits_them() {
        let list = |xs: Vec<Value>| Value::List(Arc::new(xs));
        let cases: Vec<(Value, &str, bool)> = vec![
            (Value::Int(1), "INTEGER", true),
            (Value::Int(1), "FLOAT", false),
            (Value::Int(1), "INTEGER | FLOAT", true),
            (Value::Null, "INTEGER", true),
            (Value::Null, "INTEGER NOT NULL", false),
            (Value::Null, "NULL", true),
            (Value::Int(1), "NULL", false),
            (Value::Null, "NOTHING", false),
            (Value::Null, "ANY", true),
            (Value::Null, "ANY NOT NULL", false),
            (Value::Str("a".into()), "ANY", true),
            (list(vec![Value::Int(1), Value::Int(2)]), "LIST<INTEGER>", true),
            (list(vec![Value::Int(1), Value::Str("a".into())]), "LIST<INTEGER>", false),
            (list(vec![Value::Int(1), Value::Str("a".into())]), "LIST<INTEGER | STRING>", true),
            (list(vec![Value::Int(1), Value::Null]), "LIST<INTEGER>", true),
            (list(vec![Value::Int(1), Value::Null]), "LIST<INTEGER NOT NULL>", false),
            (list(vec![]), "LIST<NOTHING>", true),
            (list(vec![]), "LIST<ANY>", true),
            (Value::Int(1), "LIST<ANY>", false),
            (list(vec![Value::Int(1)]), "PROPERTY VALUE", true),
            (list(vec![Value::Int(1), Value::Str("a".into())]), "PROPERTY VALUE", false),
            (list(vec![Value::Int(1), Value::Null]), "PROPERTY VALUE", false),
            (Value::Map(Default::default()), "PROPERTY VALUE", false),
            (Value::Map(Default::default()), "MAP", true),
        ];
        for (v, ty, want) in cases {
            assert_eq!(t(ty).admits(&v), want, "{v:?} IS :: {ty}");
        }
    }

    #[test]
    fn a_text_that_is_no_type_is_refused() {
        for bad in ["", "WIDGET", "LIST<INTEGER", "TIME ZONE", "INTEGER INTEGER", "ANY<>"] {
            assert!(TypeSpec::from_text(bad).is_err(), "{bad}");
        }
    }
}
