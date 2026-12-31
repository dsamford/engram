//! `apoc.text.*`: `join`, `split`, `replace`, `regexGroups`, `capitalize` and `clean`.
//!
//! A pattern is searched for, where `=~` holds the whole text to it. It is compiled by the same rules, refused by
//! name for the same constructs, held to the same size and kept in the same cache (`crate::regex`). One search takes
//! time in proportion to the text. A call makes one for each match, and looks at each whether its statement was
//! stopped.
//!
//! The matches are Java's: the search goes on from the end of the last one, and a character further after an empty
//! one. The `regex` crate's own iterator passes over an empty match that touches the last, which Java gives.

use super::{TEXT_A_VALUE, arguments, go_on, list, refused};
use crate::eval::EvalError;
use crate::regex::Regex;
use crate::unicode::{self, Form};
use crate::value::Value;

fn string<'a>(name: &str, v: &'a Value) -> Result<Option<&'a str>, EvalError> {
    match v {
        Value::Null => Ok(None),
        Value::Str(s) => Ok(Some(s)),
        other => Err(refused(name, format!("takes a string, got {}", other.type_name()))),
    }
}

fn compiled(pattern: &str) -> Result<Regex, EvalError> {
    crate::regex::search_cached(pattern)
        .map_err(|e| EvalError::Regex { pattern: pattern.to_string(), detail: e.to_string() })
}

/// Hand `each` the matches of `re` in `text`, as Java finds them, until it answers false.
fn each_match<'t>(
    re: &Regex,
    text: &'t str,
    mut each: impl FnMut(&regex::Captures<'t>) -> Result<bool, EvalError>,
) -> Result<(), EvalError> {
    let mut from = 0;
    while from <= text.len() {
        // Every match: one search may have gone through the whole text.
        go_on(0)?;
        let Some(found) = re.captures_from(text, from) else {
            return Ok(());
        };
        let whole = found.get(0).expect("group 0 is the match");
        from = whole.end();
        if whole.is_empty() {
            from += text[from..].chars().next().map_or(1, char::len_utf8);
        }
        if !each(&found)? {
            return Ok(());
        }
    }
    Ok(())
}

// ─── replace ────────────────────────────────────────────────────────────────

/// A piece of a replacement: text as it stands, or what a group matched.
#[derive(Debug, PartialEq)]
enum Piece<'a> {
    Text(&'a str),
    Group(usize),
}

/// A replacement as Java reads one: `$1` and `${name}` are a group, `\` takes the next character as it is. The digits
/// after `$` are taken for as long as there is such a group: `$12` of a pattern with one group is group 1, then `2`.
fn pieces<'a>(name: &str, re: &Regex, with: &'a str) -> Result<Vec<Piece<'a>>, EvalError> {
    let groups = re.groups();
    let mut out = Vec::new();
    // Where the text not put into `out` yet begins.
    let (mut plain, mut at) = (0, 0);
    let bytes = with.as_bytes();
    // Not which: a replacement may come out of a value, and a refusal is written where the value may not be.
    let no_group = || refused(name, "the replacement names a group the pattern does not have");
    while at < bytes.len() {
        match bytes[at] {
            b'\\' => {
                out.push(Piece::Text(&with[plain..at]));
                let next = with[at + 1..].chars().next();
                let next = next.ok_or_else(|| refused(name, "the replacement ends in a `\\` with nothing after it"))?;
                plain = at + 1;
                at = plain + next.len_utf8();
            }
            b'$' => {
                out.push(Piece::Text(&with[plain..at]));
                let rest = &with[at + 1..];
                if let Some(named) = rest.strip_prefix('{') {
                    let end = named.find('}').ok_or_else(|| refused(name, "a `${` in the replacement has no `}`"))?;
                    let group = &named[..end];
                    out.push(Piece::Group(re.group_named(group).ok_or_else(no_group)?));
                    at += "${".len() + end + "}".len();
                } else {
                    let digit = |i: usize| rest.as_bytes().get(i).filter(|b| b.is_ascii_digit()).map(|b| usize::from(b - b'0'));
                    let mut group = digit(0)
                        .ok_or_else(|| refused(name, "a `$` in the replacement names no group: write `\\$` for the sign"))?;
                    if group >= groups {
                        return Err(no_group());
                    }
                    let mut taken = 1;
                    while let Some(longer) = digit(taken).and_then(|d| group.checked_mul(10)?.checked_add(d)).filter(|g| *g < groups) {
                        group = longer;
                        taken += 1;
                    }
                    out.push(Piece::Group(group));
                    at += 1 + taken;
                }
                plain = at;
            }
            _ => at += 1,
        }
    }
    out.push(Piece::Text(&with[plain..]));
    out.retain(|p| *p != Piece::Text(""));
    Ok(out)
}

/// `text` with each match replaced, handed to `put` a piece at a time, in order.
fn replaced(name: &str, text: &str, pattern: &str, with: &str, mut put: impl FnMut(&str)) -> Result<(), EvalError> {
    let re = compiled(pattern)?;
    let pieces = pieces(name, &re, with)?;
    let mut last = 0;
    each_match(&re, text, |found| {
        let whole = found.get(0).expect("group 0 is the match");
        put(&text[last..whole.start()]);
        for p in &pieces {
            match p {
                Piece::Text(t) => put(t),
                Piece::Group(g) => put(found.get(*g).map_or("", |m| m.as_str())),
            }
        }
        last = whole.end();
        Ok(true)
    })?;
    put(&text[last..]);
    Ok(())
}

// ─── split ──────────────────────────────────────────────────────────────────

/// The pieces of `text` between the matches of `pattern`, handed to `put` in order, as `String.split(regex, limit)`
/// gives them: at most `limit` when it is positive, the last with all the rest; every one when it is negative; and
/// with the empty ones at the end left out when it is 0. An empty match at the start splits nothing off.
///
/// Nothing is held here: empty pieces are counted until one with text follows them, or none does.
fn split<'t>(text: &'t str, pattern: &str, limit: i64, mut put: impl FnMut(&'t str)) -> Result<(), EvalError> {
    let re = compiled(pattern)?;
    let most = usize::try_from(limit).ok().filter(|n| *n > 0).unwrap_or(usize::MAX);
    let (mut from, mut cut, mut empty) = (0, 0usize, 0usize);
    let mut give = |piece: &'t str, empty: &mut usize| {
        if limit == 0 && piece.is_empty() {
            *empty += 1;
            return;
        }
        for _ in 0..std::mem::take(empty) {
            put("");
        }
        put(piece);
    };
    if most > 1 {
        each_match(&re, text, |found| {
            let whole = found.get(0).expect("group 0 is the match");
            if whole.end() > 0 {
                give(&text[from..whole.start()], &mut empty);
                from = whole.end();
                cut += 1;
            }
            Ok(cut < most - 1)
        })?;
    }
    if cut == 0 {
        put(text);
    } else {
        give(&text[from..], &mut empty);
    }
    Ok(())
}

fn limit(name: &str, v: Option<&Value>) -> Result<Option<i64>, EvalError> {
    match v {
        None => Ok(Some(0)),
        Some(Value::Null) => Ok(None),
        Some(Value::Int(n)) => Ok(Some(*n)),
        Some(other) => Err(refused(name, format!("takes an integer for its limit, got {}", other.type_name()))),
    }
}

// ─── The calls ──────────────────────────────────────────────────────────────

/// What a call builds, in values, found without building it. `None` for one that is refused, which says why itself.
pub(super) fn builds(name: &str, vals: &[Value]) -> Option<usize> {
    match (name, vals) {
        ("apoc.text.join", [Value::List(items), Value::Str(between)]) => {
            let texts = items.iter().fold(0usize, |n, v| match v {
                Value::Str(s) => n.saturating_add(s.len()),
                _ => n.saturating_add(4),
            });
            Some(texts.saturating_add(between.len().saturating_mul(items.len())) / TEXT_A_VALUE)
        }
        ("apoc.text.replace", [Value::Str(text), Value::Str(pattern), Value::Str(with)]) => {
            let mut bytes = 0usize;
            replaced(name, text, pattern, with, |s| bytes = bytes.saturating_add(s.len())).ok()?;
            Some(bytes / TEXT_A_VALUE)
        }
        ("apoc.text.split", [Value::Str(text), Value::Str(pattern), rest @ ..]) => {
            let mut n = 0usize;
            split(text, pattern, limit(name, rest.first()).ok()??, |s| {
                n = n.saturating_add(1 + s.len() / TEXT_A_VALUE);
            })
            .ok()?;
            Some(n)
        }
        // An umlaut's two letters are no longer than it.
        ("apoc.text.clean", [Value::Str(text)]) => Some(unicode::builds(Form::Nfd, text.len()) / TEXT_A_VALUE),
        ("apoc.text.regexgroups", [Value::Str(text), Value::Str(pattern)]) => {
            let mut n = 0usize;
            each_match(&compiled(pattern).ok()?, text, |found| {
                let held = found.iter().map(|g| 1 + g.map_or(0, |m| m.len()) / TEXT_A_VALUE);
                n = n.saturating_add(held.fold(1usize, usize::saturating_add));
                Ok(true)
            })
            .ok()?;
            Some(n)
        }
        _ => None,
    }
}

pub(super) fn call(name: &str, args: &[Value]) -> Option<Result<Value, EvalError>> {
    let (from, to) = match name {
        "apoc.text.join" | "apoc.text.regexgroups" => (2, 2),
        "apoc.text.replace" => (3, 3),
        "apoc.text.split" => (2, 3),
        "apoc.text.capitalize" | "apoc.text.clean" => (1, 1),
        _ => return None,
    };
    Some(arguments(name, args, from, to).and_then(|()| answer(name, args)))
}

fn answer(name: &str, args: &[Value]) -> Result<Value, EvalError> {
    let arg = |i: usize| string(name, &args[i]);
    let piece = |s: &str| Value::Str(s.to_string());
    Ok(match name {
        "apoc.text.join" => {
            let (Some(items), Some(between)) = (list(name, &args[0])?, arg(1)?) else {
                return Ok(Value::Null);
            };
            let mut out = String::new();
            for (i, v) in items.iter().enumerate() {
                go_on(i)?;
                if i > 0 {
                    out.push_str(between);
                }
                // Java writes a null among the texts by its name.
                out.push_str(string(name, v)?.unwrap_or("null"));
            }
            Value::Str(out)
        }
        "apoc.text.replace" => {
            let (Some(text), Some(pattern), Some(with)) = (arg(0)?, arg(1)?, arg(2)?) else {
                return Ok(Value::Null);
            };
            let mut out = String::new();
            replaced(name, text, pattern, with, |s| out.push_str(s))?;
            Value::Str(out)
        }
        "apoc.text.split" => {
            let (Some(text), Some(pattern), Some(most)) = (arg(0)?, arg(1)?, limit(name, args.get(2))?) else {
                return Ok(Value::Null);
            };
            let mut out = Vec::new();
            split(text, pattern, most, |s| out.push(piece(s)))?;
            Value::List(out.into())
        }
        "apoc.text.regexgroups" => {
            let mut out = Vec::new();
            if let (Some(text), Some(pattern)) = (arg(0)?, arg(1)?) {
                each_match(&compiled(pattern)?, text, |found| {
                    let groups: Vec<Value> = found.iter().map(|g| g.map_or(Value::Null, |m| piece(m.as_str()))).collect();
                    out.push(Value::List(groups.into()));
                    Ok(true)
                })?;
            }
            Value::List(out.into())
        }
        // APOC fails on a null and on an empty text: each is itself here.
        "apoc.text.capitalize" => match arg(0)? {
            None => Value::Null,
            Some(text) => {
                let mut rest = text.chars();
                let first = rest.next().into_iter().flat_map(char::to_uppercase);
                Value::Str(first.collect::<String>() + rest.as_str())
            }
        },
        // Letters and digits alone, without their marks, in lower case; and the German umlauts, each one character,
        // as the two letters they are written by.
        "apoc.text.clean" => match arg(0)? {
            None => Value::Null,
            Some(text) => {
                let mut spelled = String::with_capacity(text.len());
                for (i, c) in text.chars().enumerate() {
                    go_on(i)?;
                    match c {
                        'Ä' => spelled.push_str("Ae"),
                        'Ü' => spelled.push_str("Ue"),
                        'Ö' => spelled.push_str("Oe"),
                        'ä' => spelled.push_str("ae"),
                        'ü' => spelled.push_str("ue"),
                        'ö' => spelled.push_str("oe"),
                        'ß' => spelled.push_str("ss"),
                        c => spelled.push(c),
                    }
                }
                let apart = unicode::normalized(Form::Nfd, &spelled)?;
                let mut out = String::with_capacity(apart.len());
                let kept = compiled("[\\p{L}\\p{N}]+")?;
                each_match(&kept, &apart, |found| {
                    out.push_str(found.get(0).expect("group 0 is the match").as_str());
                    Ok(true)
                })?;
                Value::Str(out.to_lowercase())
            }
        },
        other => return Err(EvalError::UnknownFunction(other.to_string())),
    })
}
