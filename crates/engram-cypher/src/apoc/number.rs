//! `apoc.number.format(number, pattern, language)`: a number by a pattern of `java.text.DecimalFormat`.
//!
//! Taken: `0 # , .`, `%` and `‰`, text around the number, quoted by `'` where it must be, and a second pattern after
//! `;` for the negative. Refused by name: an exponent (`0.##E0`) and the currency sign. Rounded to the even neighbour
//! of the number's exact value, as Java rounds it.
//!
//! The languages are those of [`SEPARATORS`]: the signs of any other are a matter of the Java release that answers.

use super::refused;
use crate::eval::EvalError;
use crate::value::Value;

/// The grouping sign and the decimal sign of a language.
const SEPARATORS: &[(&str, char, char)] = &[
    ("da", '.', ','),
    ("de", '.', ','),
    ("en", ',', '.'),
    ("es", '.', ','),
    ("he", ',', '.'),
    ("id", '.', ','),
    ("it", '.', ','),
    ("ja", ',', '.'),
    ("ko", ',', '.'),
    ("nl", '.', ','),
    ("pt", '.', ','),
    ("th", ',', '.'),
    ("tr", '.', ','),
    ("zh", ',', '.'),
];

/// The most characters of a pattern, and so of what it writes beside the number's own digits.
const PATTERN_MAX: usize = 1000;

#[derive(Default)]
struct Pattern {
    prefix: String,
    suffix: String,
    negative: Option<(String, String)>,
    whole_least: usize,
    part_least: usize,
    part_most: usize,
    /// Digits between two grouping signs; 0 for none.
    group: usize,
    times: i64,
}

/// One half of a pattern, up to a `;` that isn't quoted: its text before and after the number, and the number's part.
fn half<'p>(name: &str, rest: &mut std::iter::Peekable<std::str::Chars<'p>>, times: &mut i64) -> Result<(String, String, String), EvalError> {
    let (mut before, mut number, mut after) = (String::new(), String::new(), String::new());
    let mut quoted = false;
    while let Some(c) = rest.next() {
        let past = !number.is_empty();
        let none_after = after.is_empty();
        let text = if past { &mut after } else { &mut before };
        if c == '\'' {
            // Two of them are the sign itself.
            if rest.peek() == Some(&'\'') {
                rest.next();
                text.push('\'');
            } else {
                quoted = !quoted;
            }
            continue;
        }
        if quoted {
            text.push(c);
            continue;
        }
        match c {
            ';' => return Ok((before, number, after)),
            '0' | '#' | ',' | '.' if none_after => number.push(c),
            '0' | '#' | ',' | '.' | '1'..='9' => return Err(refused(name, "takes a pattern with one number in it, and other digits in quotes")),
            'E' if past => return Err(refused(name, "takes no exponent in its pattern")),
            '\u{a4}' => return Err(refused(name, "takes no currency sign in its pattern")),
            '%' | '\u{2030}' => {
                *times = if c == '%' { 100 } else { 1000 };
                text.push(c);
            }
            c => text.push(c),
        }
    }
    if quoted {
        return Err(refused(name, "takes a pattern whose quotes are closed"));
    }
    Ok((before, number, after))
}

fn pattern(name: &str, text: &str) -> Result<Pattern, EvalError> {
    let wrong = || refused(name, "takes a pattern such as #,##0.00");
    if text.chars().count() > PATTERN_MAX {
        return Err(refused(name, format!("takes a pattern of at most {PATTERN_MAX} characters")));
    }
    let mut rest = text.chars().peekable();
    let mut p = Pattern { times: 1, ..Pattern::default() };
    let (prefix, number, suffix) = half(name, &mut rest, &mut p.times)?;
    if rest.peek().is_some() {
        // Of the negative's pattern only its text counts.
        let (before, _, after) = half(name, &mut rest, &mut 1)?;
        if (&before, &after) != (&prefix, &suffix) {
            p.negative = Some((before, after));
        }
    }
    (p.prefix, p.suffix) = (prefix, suffix);
    // As DecimalFormat.applyPattern counts them: `#` before the first `0`, the `0`s, and `#` after them.
    let (mut left, mut zeros, mut right) = (0usize, 0usize, 0usize);
    let (mut point, mut group) = (None, None::<usize>);
    for c in number.chars() {
        match c {
            ',' if point.is_none() => group = Some(0),
            '.' if point.is_none() => point = Some(left + zeros + right),
            '0' if right == 0 => zeros += 1,
            '#' if zeros > 0 => right += 1,
            '#' => left += 1,
            _ => return Err(wrong()),
        }
        if matches!(c, '0' | '#') && point.is_none() {
            group = group.map(|n| n + 1);
        }
    }
    if zeros == 0 && left > 0 {
        if let Some(at) = point {
            let n = at.max(1);
            right = left - n;
            left = n - 1;
            zeros = 1;
        }
    }
    let all = left + zeros + right;
    if group == Some(0) || point.is_some_and(|at| at < left || at > left + zeros) || (all == 0 && !number.is_empty()) {
        return Err(wrong());
    }
    let at = point.unwrap_or(all);
    p.whole_least = at.saturating_sub(left);
    p.part_least = (left + zeros).saturating_sub(at);
    p.part_most = all - at;
    p.group = group.unwrap_or(0);
    Ok(p)
}

/// The digits of a finite number of no sign, before and after its point, at most `most` after it.
fn digits(v: f64, most: usize) -> (String, String) {
    // The shortest text that is the number, where it fits: 0.1 has one digit, whatever its exact value has.
    let short = format!("{v}");
    let fits = short.split_once('.').is_none_or(|(_, part)| part.len() <= most);
    let text = if fits { short } else { format!("{v:.most$}") };
    match text.split_once('.') {
        Some((whole, part)) => (whole.to_string(), part.to_string()),
        None => (text, String::new()),
    }
}

pub(super) fn format(name: &str, args: &[Value]) -> Result<Value, EvalError> {
    let text = |i: usize| match args.get(i) {
        None | Some(Value::Null) => Ok(""),
        Some(Value::Str(s)) => Ok(s.as_str()),
        Some(other) => Err(refused(name, format!("takes a string for its pattern and its language, got {}", other.type_name()))),
    };
    let (written, language) = (text(1)?, text(2)?);
    // What is no number is answered with null, and so is a language that is none.
    if !matches!(args[0], Value::Int(_) | Value::Float(_)) {
        return Ok(Value::Null);
    }
    let language = if language.is_empty() { "en" } else { language };
    let Some(&(_, grouping, point)) = SEPARATORS.iter().find(|(l, ..)| *l == language) else {
        if language.len() == 2 && language.bytes().all(|b| b.is_ascii_lowercase()) {
            let known: Vec<&str> = SEPARATORS.iter().map(|(l, ..)| *l).collect();
            return Err(refused(name, format!("knows the signs of these languages: {}", known.join(", "))));
        }
        return Ok(Value::Null);
    };
    let p = pattern(name, if written.is_empty() { "#,##0.###" } else { written })?;
    let (negative, whole, part) = match args[0] {
        Value::Int(i) => {
            let n = i128::from(i) * i128::from(p.times);
            (n < 0, n.unsigned_abs().to_string(), String::new())
        }
        Value::Float(f) if f.is_nan() => return Ok(Value::Str("NaN".into())),
        Value::Float(f) => {
            let n = f * p.times as f64;
            if n.is_infinite() {
                (n < 0.0, "\u{221e}".to_string(), String::new())
            } else {
                let (whole, part) = digits(n.abs(), p.part_most);
                (n.is_sign_negative(), whole, part)
            }
        }
        _ => return Ok(Value::Null),
    };
    let endless = whole == "\u{221e}";
    let mut number = String::new();
    // A whole part of nothing is written only where the pattern asks for it, or where nothing else is.
    let whole = if whole == "0" { "" } else { whole.as_str() };
    let part = part.trim_end_matches('0');
    let pad = if endless { 0 } else { p.whole_least.saturating_sub(whole.len()) };
    let places = pad + whole.chars().count();
    for (i, c) in std::iter::repeat_n('0', pad).chain(whole.chars()).enumerate() {
        if i > 0 && p.group > 0 && (places - i) % p.group == 0 {
            number.push(grouping);
        }
        number.push(c);
    }
    let least = if endless { 0 } else { p.part_least };
    if number.is_empty() && part.is_empty() && least == 0 {
        number.push('0');
    }
    if !part.is_empty() || least > 0 {
        number.push(point);
        number.push_str(part);
        number.extend(std::iter::repeat_n('0', least.saturating_sub(part.len())));
    }
    Ok(Value::Str(match (negative, &p.negative) {
        (true, Some((before, after))) => format!("{before}{number}{after}"),
        (true, None) => format!("-{}{number}{}", p.prefix, p.suffix),
        (false, _) => format!("{}{number}{}", p.prefix, p.suffix),
    }))
}
