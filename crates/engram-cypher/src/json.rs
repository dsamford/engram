//! A minimal JSON codec for the `apoc.convert.*` trio — the only JSON this
//! crate needs, written here rather than pulling a dependency into the
//! zero-dep core.

use std::collections::BTreeMap;

use crate::eval::MAX_VALUE_DEPTH;
use crate::value::Value;

/// Render a value as JSON. Null renders as `null`; floats use Rust's
/// shortest-round-trip formatting; non-finite floats render as `null`
/// (JSON has no NaN, and refusing the whole document for one NaN would make
/// serialisation data-dependent in a way callers cannot see).
pub fn to_json(v: &Value) -> String {
    let mut s = String::new();
    write_json(v, &mut s);
    s
}

fn write_json(v: &Value, out: &mut String) {
    match v {
        Value::Null => out.push_str("null"),
        Value::Bool(b) => out.push_str(if *b { "true" } else { "false" }),
        Value::Int(i) => out.push_str(&i.to_string()),
        Value::Float(f) => {
            if f.is_finite() {
                out.push_str(&format!("{f:?}"));
            } else {
                out.push_str("null");
            }
        }
        Value::Str(s) => write_json_string(s, out),
        Value::List(items) => {
            out.push('[');
            for (i, item) in items.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                write_json(item, out);
            }
            out.push(']');
        }
        Value::Map(entries) => {
            out.push('{');
            for (i, (k, item)) in entries.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                write_json_string(k, out);
                out.push(':');
                write_json(item, out);
            }
            out.push('}');
        }
        // A VECTOR is its coordinates, as a JSON array of numbers.
        Value::Vector(v) => write_json(&Value::List(v.to_values().into()), out),
        // A MATRIX is its rows, decoded: an array of arrays of numbers.
        Value::Matrix(m) => write_json(&crate::eval::matrix_as_list(m), out),
        // A SPARSE value is its `{term: weight}` map.
        Value::Sparse(s) => write_json(&s.to_map(), out),
        // A POINT is the map `point()` makes it of again.
        Value::Point(p) => write_json(&p.to_map(), out),
        // apoc.convert.toJson on a node/relationship renders the PROPERTY
        // map — APOC's behaviour, and the only lossless JSON reading.
        Value::Node { props, .. } | Value::Rel { props, .. } => {
            write_json(&Value::Map(props.clone()), out);
        }
        Value::Peer { .. } if crate::made_up::props(v).is_some() => {
            write_json(&Value::Map(crate::made_up::props(v).cloned().unwrap_or_default()), out);
        }
        // Temporals render as their ISO strings — what APOC does.
        other => write_json_string(&crate::temporal_to_string(other), out),
    }
}

fn write_json_string(s: &str, out: &mut String) {
    out.push('"');
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out.push('"');
}

/// Why a document was refused.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum JsonError {
    /// It is not JSON: what was expected, and where.
    Malformed(String),
    /// It nests deeper than a value may ([`MAX_VALUE_DEPTH`]) — refused at
    /// the bracket that would open the level past the limit, whatever the
    /// rest of the text holds.
    Nesting {
        /// Byte offset of that bracket.
        at: usize,
    },
}

impl std::fmt::Display for JsonError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            JsonError::Malformed(what) => write!(f, "{what}"),
            JsonError::Nesting { at } => write!(
                f,
                "JSON nested more than {MAX_VALUE_DEPTH} deep (MAX_VALUE_DEPTH) at byte {at}"
            ),
        }
    }
}

impl std::error::Error for JsonError {}

impl From<String> for JsonError {
    fn from(what: String) -> Self {
        JsonError::Malformed(what)
    }
}

/// Parse JSON into a value. Strict: trailing input, bad escapes and malformed
/// numbers refuse with a position, and so does a document nested deeper than
/// [`MAX_VALUE_DEPTH`].
pub fn from_json(src: &str) -> Result<Value, String> {
    parse_json(src).map_err(|e| e.to_string())
}

/// As [`from_json`], saying WHY a document was refused — so that a caller
/// can tell one that is too deep to be a value from one that is not JSON.
pub fn parse_json(src: &str) -> Result<Value, JsonError> {
    let b = src.as_bytes();
    let mut i = 0usize;
    let v = parse_value(b, &mut i)?;
    skip_ws(b, &mut i);
    if i != b.len() {
        return Err(JsonError::Malformed(format!("trailing input at byte {i}")));
    }
    Ok(v)
}

/// The values of every array `src` spells, at every depth, counted without building one (ledger L-2367): what
/// [`parse_json`] would build, charged before it builds it (`charge_before_building`). A map's entries are not
/// counted, as the list rule counts no map's. For text that is not JSON the count is of what it would have spelled,
/// and the parse refuses it after.
///
/// One pass over the bytes. It holds a flag for each container still open, no more than the parser holds (a
/// document deeper than [`MAX_VALUE_DEPTH`] is refused by the parse).
pub(crate) fn array_values(src: &str) -> usize {
    let b = src.as_bytes();
    let mut count = 0usize;
    // For each container still open: whether it is an array.
    let mut arrays: Vec<bool> = Vec::new();
    // An array was just opened, and the next value read is its first.
    let mut first = false;
    let mut i = 0usize;
    while i < b.len() {
        let c = b[i];
        if !matches!(c, b' ' | b'\t' | b'\r' | b'\n' | b']' | b'}' | b',') && first {
            count = count.saturating_add(1);
            first = false;
        }
        match c {
            b'"' => {
                // A string: its contents are no structure, escapes and all.
                i += 1;
                while i < b.len() && b[i] != b'"' {
                    i += if b[i] == b'\\' { 2 } else { 1 };
                }
            }
            b'[' => {
                if arrays.len() <= MAX_VALUE_DEPTH {
                    arrays.push(true);
                }
                first = true;
            }
            b'{' if arrays.len() <= MAX_VALUE_DEPTH => arrays.push(false),
            b']' | b'}' => {
                first = false;
                arrays.pop();
            }
            b',' if arrays.last() == Some(&true) => count = count.saturating_add(1),
            _ => {}
        }
        i += 1;
    }
    count
}

fn skip_ws(b: &[u8], i: &mut usize) {
    while *i < b.len() && matches!(b[*i], b' ' | b'\t' | b'\r' | b'\n') {
        *i += 1;
    }
}

/// A container whose closing bracket has not been read yet.
enum Open {
    /// `[`, and the elements read so far.
    List(Vec<Value>),
    /// `{`, the entries read so far, and the key whose value is being read.
    Map(BTreeMap<String, Value>, String),
}

/// A key and its colon: `"k" :`, leaving the cursor at the value.
fn parse_key(b: &[u8], i: &mut usize) -> Result<String, String> {
    skip_ws(b, i);
    let key = parse_string(b, i)?;
    skip_ws(b, i);
    if b.get(*i) != Some(&b':') {
        return Err(format!("expected `:` at byte {i}", i = *i));
    }
    *i += 1;
    Ok(key)
}

/// Read one value — a loop over the text, not a recursion into it.
///
/// # Why not the obvious recursive reader
///
/// This was one: a list's elements were read by calling the reader again. A
/// document is TEXT, and text nests as deep as it is long — the argument of
/// `apoc.convert.fromJsonList($s)` is a string parameter, which PackStream
/// carries as a scalar, so no limit on the wire sees inside it. On the
/// declared 4 MiB stack, unoptimised, 2,000 `[` in a row overflowed the
/// reader — the process, not the statement — and 1,500 came back as a list
/// nested 1,500 deep, twelve times past [`MAX_VALUE_DEPTH`], which
/// everything that then handled the value recursed into in its turn.
///
/// So the containers still open are kept in a list (`open`), and a bracket
/// that would open one more than [`MAX_VALUE_DEPTH`] refuses the document
/// there. The reader's own stack is one frame however deep the text goes,
/// and what it returns is within the limit by construction: nothing a caller
/// forgets to check can let a deeper value through.
fn parse_value(b: &[u8], i: &mut usize) -> Result<Value, JsonError> {
    let mut open: Vec<Open> = Vec::new();
    loop {
        // A value begins here: a scalar, an empty container, or a container
        // to open — after which the next value is its first.
        skip_ws(b, i);
        let mut value = match b.get(*i) {
            None => return Err(JsonError::Malformed("unexpected end of JSON".into())),
            Some(b'n') => lit(b, i, "null", Value::Null)?,
            Some(b't') => lit(b, i, "true", Value::Bool(true))?,
            Some(b'f') => lit(b, i, "false", Value::Bool(false))?,
            Some(b'"') => Value::Str(parse_string(b, i)?),
            Some(bracket @ (b'[' | b'{')) => {
                // An empty container is a level too: `[[]]` nests two deep.
                if open.len() >= MAX_VALUE_DEPTH {
                    return Err(JsonError::Nesting { at: *i });
                }
                let (close, list) = if *bracket == b'[' { (b']', true) } else { (b'}', false) };
                *i += 1;
                skip_ws(b, i);
                if b.get(*i) == Some(&close) {
                    *i += 1;
                    if list { Value::List(Vec::new().into()) } else { Value::Map(BTreeMap::new()) }
                } else {
                    open.push(if list {
                        Open::List(Vec::new())
                    } else {
                        Open::Map(BTreeMap::new(), parse_key(b, i)?)
                    });
                    continue;
                }
            }
            Some(_) => parse_number(b, i)?,
        };
        // A value is complete. It belongs to the innermost open container —
        // which a `,` continues and a closing bracket completes, making it
        // the value that belongs to the one around it, and so on outwards.
        loop {
            let Some(container) = open.last_mut() else {
                return Ok(value);
            };
            let closed = match container {
                Open::List(items) => {
                    items.push(value);
                    skip_ws(b, i);
                    match b.get(*i) {
                        Some(b',') => false,
                        Some(b']') => true,
                        _ => return Err(format!("expected `,` or `]` at byte {i}", i = *i).into()),
                    }
                }
                Open::Map(map, key) => {
                    map.insert(std::mem::take(key), value);
                    skip_ws(b, i);
                    match b.get(*i) {
                        Some(b',') => false,
                        Some(b'}') => true,
                        _ => return Err(format!("expected `,` or `}}` at byte {i}", i = *i).into()),
                    }
                }
            };
            *i += 1;
            if !closed {
                // The next element — and, in a map, its key first.
                if let Open::Map(_, key) = container {
                    *key = parse_key(b, i)?;
                }
                break;
            }
            value = match open.pop() {
                Some(Open::List(items)) => Value::List(items.into()),
                Some(Open::Map(map, _)) => Value::Map(map),
                None => unreachable!("the container just closed was open"),
            };
        }
    }
}

fn lit(b: &[u8], i: &mut usize, word: &str, v: Value) -> Result<Value, String> {
    if b[*i..].starts_with(word.as_bytes()) {
        *i += word.len();
        Ok(v)
    } else {
        Err(format!("malformed literal at byte {i}", i = *i))
    }
}

fn parse_string(b: &[u8], i: &mut usize) -> Result<String, String> {
    if b.get(*i) != Some(&b'"') {
        return Err(format!("expected `\"` at byte {i}", i = *i));
    }
    *i += 1;
    let mut s = String::new();
    loop {
        match b.get(*i) {
            None => return Err("unterminated JSON string".into()),
            Some(b'"') => {
                *i += 1;
                return Ok(s);
            }
            Some(b'\\') => {
                let esc = b.get(*i + 1).ok_or("unterminated escape")?;
                match esc {
                    b'"' => s.push('"'),
                    b'\\' => s.push('\\'),
                    b'/' => s.push('/'),
                    b'n' => s.push('\n'),
                    b'r' => s.push('\r'),
                    b't' => s.push('\t'),
                    b'b' => s.push('\u{8}'),
                    b'f' => s.push('\u{c}'),
                    b'u' => {
                        let hex = b
                            .get(*i + 2..*i + 6)
                            .ok_or("truncated \\u escape")
                            .and_then(|h| std::str::from_utf8(h).map_err(|_| "bad \\u escape"))?;
                        let cp = u32::from_str_radix(hex, 16).map_err(|_| "bad \\u escape")?;
                        // Surrogate pairs: JSON's one wrinkle.
                        if (0xD800..0xDC00).contains(&cp) {
                            let lo_hex = b
                                .get(*i + 8..*i + 12)
                                .filter(|_| b.get(*i + 6..*i + 8) == Some(b"\\u"))
                                .ok_or("lone high surrogate")
                                .and_then(|h| {
                                    std::str::from_utf8(h).map_err(|_| "bad low surrogate")
                                })?;
                            let lo =
                                u32::from_str_radix(lo_hex, 16).map_err(|_| "bad low surrogate")?;
                            if !(0xDC00..0xE000).contains(&lo) {
                                return Err("invalid low surrogate".into());
                            }
                            let c = 0x10000 + ((cp - 0xD800) << 10) + (lo - 0xDC00);
                            s.push(char::from_u32(c).ok_or("invalid surrogate pair")?);
                            *i += 12;
                            continue;
                        }
                        s.push(char::from_u32(cp).ok_or("invalid code point")?);
                        *i += 6;
                        continue;
                    }
                    _ => return Err(format!("unknown escape at byte {i}", i = *i)),
                }
                *i += 2;
            }
            Some(_) => {
                let start = *i;
                while *i < b.len() && b[*i] != b'"' && b[*i] != b'\\' {
                    *i += 1;
                }
                s.push_str(
                    std::str::from_utf8(&b[start..*i]).map_err(|_| "invalid UTF-8 in JSON")?,
                );
            }
        }
    }
}

fn parse_number(b: &[u8], i: &mut usize) -> Result<Value, String> {
    let start = *i;
    if b.get(*i) == Some(&b'-') {
        *i += 1;
    }
    while *i < b.len() && b[*i].is_ascii_digit() {
        *i += 1;
    }
    let mut is_float = false;
    if b.get(*i) == Some(&b'.') {
        is_float = true;
        *i += 1;
        while *i < b.len() && b[*i].is_ascii_digit() {
            *i += 1;
        }
    }
    if matches!(b.get(*i), Some(b'e') | Some(b'E')) {
        is_float = true;
        *i += 1;
        if matches!(b.get(*i), Some(b'+') | Some(b'-')) {
            *i += 1;
        }
        while *i < b.len() && b[*i].is_ascii_digit() {
            *i += 1;
        }
    }
    let text = std::str::from_utf8(&b[start..*i]).map_err(|_| "bad number")?;
    if text.is_empty() || text == "-" {
        return Err(format!("malformed number at byte {start}"));
    }
    if is_float {
        text.parse()
            .map(Value::Float)
            .map_err(|_| format!("malformed number `{text}`"))
    } else {
        // An integer too large for i64 falls back to float rather than
        // refusing: JSON in the wild carries them, and the alternative loses
        // the whole document for one large id — but the fallback is LOSSY,
        // which is why the manifest and wire layers never route ids through
        // JSON.
        match text.parse::<i64>() {
            Ok(v) => Ok(Value::Int(v)),
            Err(_) => text
                .parse()
                .map(Value::Float)
                .map_err(|_| format!("malformed number `{text}`")),
        }
    }
}
