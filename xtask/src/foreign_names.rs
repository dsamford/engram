//! Foreign schema names stay out of the tree (ledger L-2405).
//!
//! engram is measured against a production application's statements, and that
//! application's labels, relationship types and property keys are its own:
//! together they say what it models. The tree names none of them. Tests,
//! examples and records use synthetic names instead, and this rule holds that.
//!
//! The rule reads the names as SHA-256 digests from [`LIST_FILE`] at the
//! repository root, so the tree that holds the rule never holds the names. Like
//! `scrub-rules.txt`, the file is not in the publish allow-list: a published
//! tree carries neither, and there the rule says so and passes. A tree that
//! carries `scrub-rules.txt` but not the list FAILS, because a rule that cannot
//! read its list finds nothing, and finding nothing is the shape of a pass.
//!
//! Two kinds of name, one per line of the list:
//! - `d` (distinctive), a compound such as a two-word label, or a property
//!   key. It fails wherever it stands as a word.
//! - `g` (generic), a plain word that engram's own code and prose use too. It
//!   fails only where it stands as a label or a relationship type:
//!   - in a pattern: `(v:Name`, `(:Name`, `:A:Name`, `[r:NAME`, `|NAME` inside
//!     brackets, and `|Name` after another label, `(v:A|Name)`;
//!   - as a label after an index hint's or a label predicate's keyword,
//!     `USING INDEX v:Name(k)`, `USING SCAN v:Name`, `WHERE v:Name`,
//!     `AND NOT v:Name`, `SET v:Name`, `REMOVE v:Name`;
//!   - as `:Name` or `v:Name` opening a string or a code span, the way a test
//!     passes a label predicate and a comment names a label;
//!   - as the whole of a quoted string near a `type(..)` or `labels(..)`, the
//!     name a statement compares one to: within 200 bytes along its line, and
//!     in a Rust source anywhere in the string literal or comment it stands in;
//!   - as the whole of a quoted string or a code span when it is written in
//!     capitals, which is how a relationship type is written and a word of
//!     prose is not, unless it is a word of Cypher itself;
//!   - anywhere as a word when it is two or more words in capitals joined by
//!     underscores, a spelling prose has no word of (ledger L-2427).
//!
//!   In Rust all of that is only inside a string literal or a comment, since
//!   `(kind: Kind)` in code is a parameter, not a pattern.
//!
//! The rule proves itself on every run against a fixture built from four
//! canary names, assembled from parts so this source never holds one as a
//! word. Their digests must be in the list, so a list replaced by a stub fails
//! too.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};

/// The digest list, relative to the repository root.
pub(crate) const LIST_FILE: &str = "foreign-names.txt";

/// The file whose presence marks the private tree (see the module's notes).
const PRIVATE_MARK: &str = "scrub-rules.txt";

/// Files read: the tree's text, by extension.
const EXTS: &[&str] = &[
    "rs", "md", "json", "jsonl", "toml", "py", "sh", "yaml", "yml", "txt", "cypher", "js", "mjs",
    "ts", "csv", "tsv", "html", "seed",
];

/// Paths never read: the list itself, the publication scrub's rules, and the
/// vendored openCypher TCK, whose names are its own.
const NOT_READ: &[&str] = &[LIST_FILE, PRIVATE_MARK, "crates/engram-tck/features"];

/// What a listed digest forbids.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Kind {
    /// Fails as a word anywhere.
    Distinctive,
    /// Fails as a label or a relationship type in a pattern.
    Generic,
}

/// The list: each digest, as 64 lowercase hex digits, and its kind.
pub(crate) type List = BTreeMap<String, Kind>;

// ─── SHA-256 (FIPS 180-4), carried here because xtask takes no dependencies ──

#[rustfmt::skip]
const K: [u32; 64] = [
    0x428a_2f98, 0x7137_4491, 0xb5c0_fbcf, 0xe9b5_dba5, 0x3956_c25b, 0x59f1_11f1, 0x923f_82a4,
    0xab1c_5ed5, 0xd807_aa98, 0x1283_5b01, 0x2431_85be, 0x550c_7dc3, 0x72be_5d74, 0x80de_b1fe,
    0x9bdc_06a7, 0xc19b_f174, 0xe49b_69c1, 0xefbe_4786, 0x0fc1_9dc6, 0x240c_a1cc, 0x2de9_2c6f,
    0x4a74_84aa, 0x5cb0_a9dc, 0x76f9_88da, 0x983e_5152, 0xa831_c66d, 0xb003_27c8, 0xbf59_7fc7,
    0xc6e0_0bf3, 0xd5a7_9147, 0x06ca_6351, 0x1429_2967, 0x27b7_0a85, 0x2e1b_2138, 0x4d2c_6dfc,
    0x5338_0d13, 0x650a_7354, 0x766a_0abb, 0x81c2_c92e, 0x9272_2c85, 0xa2bf_e8a1, 0xa81a_664b,
    0xc24b_8b70, 0xc76c_51a3, 0xd192_e819, 0xd699_0624, 0xf40e_3585, 0x106a_a070, 0x19a4_c116,
    0x1e37_6c08, 0x2748_774c, 0x34b0_bcb5, 0x391c_0cb3, 0x4ed8_aa4a, 0x5b9c_ca4f, 0x682e_6ff3,
    0x748f_82ee, 0x78a5_636f, 0x84c8_7814, 0x8cc7_0208, 0x90be_fffa, 0xa450_6ceb, 0xbef9_a3f7,
    0xc671_78f2,
];

#[rustfmt::skip]
const H0: [u32; 8] = [
    0x6a09_e667, 0xbb67_ae85, 0x3c6e_f372, 0xa54f_f53a, 0x510e_527f, 0x9b05_688c, 0x1f83_d9ab,
    0x5be0_cd19,
];

/// SHA-256 of `data`.
pub(crate) fn sha256(data: &[u8]) -> [u8; 32] {
    let bits = u64::try_from(data.len())
        .unwrap_or(u64::MAX)
        .wrapping_mul(8);
    let mut msg = data.to_vec();
    msg.push(0x80);
    while msg.len() % 64 != 56 {
        msg.push(0);
    }
    msg.extend_from_slice(&bits.to_be_bytes());
    let mut h = H0;
    for block in msg.chunks_exact(64) {
        let mut w = [0u32; 64];
        for (i, word) in block.chunks_exact(4).enumerate() {
            w[i] = u32::from_be_bytes([word[0], word[1], word[2], word[3]]);
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16]
                .wrapping_add(s0)
                .wrapping_add(w[i - 7])
                .wrapping_add(s1);
        }
        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut hh] = h;
        for (k, wi) in K.iter().zip(w.iter()) {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ (!e & g);
            let t1 = hh
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(*k)
                .wrapping_add(*wi);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let t2 = s0.wrapping_add(maj);
            hh = g;
            g = f;
            f = e;
            e = d.wrapping_add(t1);
            d = c;
            c = b;
            b = a;
            a = t1.wrapping_add(t2);
        }
        for (x, y) in h.iter_mut().zip([a, b, c, d, e, f, g, hh]) {
            *x = x.wrapping_add(y);
        }
    }
    let mut out = [0u8; 32];
    for (i, x) in h.iter().enumerate() {
        out[i * 4..i * 4 + 4].copy_from_slice(&x.to_be_bytes());
    }
    out
}

/// `bytes` as lowercase hex.
pub(crate) fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

// ─── The list ────────────────────────────────────────────────────────────────

/// Parse the list. Every failure is an `Err`: a list read as empty would pass
/// every tree.
pub(crate) fn parse_list(text: &str) -> Result<List, String> {
    let mut list = List::new();
    for (n, line) in text.lines().enumerate() {
        let t = line.trim();
        if t.is_empty() || t.starts_with('#') {
            continue;
        }
        let (kind, digest) = match t.split_once(' ') {
            Some(("d", h)) => (Kind::Distinctive, h.trim()),
            Some(("g", h)) => (Kind::Generic, h.trim()),
            _ => {
                return Err(format!(
                    "line {}: expected `d <sha256>` or `g <sha256>`",
                    n + 1
                ));
            }
        };
        if digest.len() != 64
            || !digest
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        {
            return Err(format!("line {}: not 64 lowercase hex digits", n + 1));
        }
        list.insert(digest.to_string(), kind);
    }
    if list.is_empty() {
        return Err("no digests".to_string());
    }
    Ok(list)
}

// ─── Where a word stands ─────────────────────────────────────────────────────

/// The canary names, assembled so this source holds none as a word: a
/// distinctive one, a generic label, and two generic relationship types, one
/// a single word in capitals and one joined by an underscore.
fn canaries() -> (String, String, String, String) {
    (
        ["Quillon", "Ledger", "Row"].concat(),
        ["Ostra", "kon"].concat(),
        ["OSTRA", "KONS"].concat(),
        ["OSTRA", "KONS", "_TO"].concat(),
    )
}

/// Whether `c` continues a word.
fn word_char(c: u8) -> bool {
    c.is_ascii_alphanumeric() || c == b'_'
}

/// Whether the word ending at `end` in `t` is one after which `v:Name` names
/// a label: a planner hint's `INDEX`, `SEEK` or `SCAN`, or a label
/// predicate's or a label write's `WHERE`, `AND`, `OR`, `XOR`, `NOT`, `SET`
/// or `REMOVE`, in any case.
fn label_keyword_before(t: &[u8], end: usize) -> bool {
    let mut start = end;
    while start > 0 && word_char(t[start - 1]) {
        start -= 1;
    }
    let w = &t[start..end];
    [
        b"INDEX".as_slice(),
        b"SEEK",
        b"SCAN",
        b"WHERE",
        b"AND",
        b"OR",
        b"XOR",
        b"NOT",
        b"SET",
        b"REMOVE",
    ]
    .iter()
    .any(|k| w.eq_ignore_ascii_case(k))
}

/// `j` moved back over the spaces and tabs before it.
fn back_spaces(t: &[u8], mut j: usize) -> usize {
    while j > 0 && (t[j - 1] == b' ' || t[j - 1] == b'\t') {
        j -= 1;
    }
    j
}

/// Whether `c` opens (or closes) a string or a code span.
fn quote(c: u8) -> bool {
    matches!(c, b'\'' | b'"' | b'`')
}

/// Whether what ends at `j` in `t` is a label chain's start, read backwards
/// from the colon at `t[j - 1]`: up to eight `:Label` steps, then an optional
/// variable, then `(` or `[`, or a keyword after which `v:Name` names a label
/// ([`label_keyword_before`]), or the quote that opens a string or a code
/// span (`":Name"`, `` `v:Name` ``). `tight` says no space stood between the
/// first colon and the name: a quote counts only then, and only with no space
/// on its own side either, so `"kind": Name` is a map's entry and not a label.
fn label_chain(t: &[u8], mut j: usize, tight: bool) -> bool {
    for _ in 0..8 {
        if j == 0 || t[j - 1] != b':' {
            return false;
        }
        let colon = j - 1;
        j = back_spaces(t, colon);
        if j == 0 {
            return false;
        }
        if t[j - 1] == b'(' || t[j - 1] == b'[' {
            return true;
        }
        if tight && j == colon && quote(t[j - 1]) {
            return true;
        }
        if !word_char(t[j - 1]) {
            return false;
        }
        let word_end = j;
        while j > 0 && word_char(t[j - 1]) {
            j -= 1;
        }
        let var_start = j;
        j = back_spaces(t, j);
        if j == 0 {
            return false;
        }
        if t[j - 1] == b'(' || t[j - 1] == b'[' {
            return true;
        }
        if j < var_start && label_keyword_before(t, j) {
            return true;
        }
        if tight && j == var_start && word_end == colon && quote(t[j - 1]) {
            return true;
        }
    }
    false
}

/// Whether the word starting at `at` in `t` stands as a label or a
/// relationship type in a pattern: after `(v:`, `(:`, `:A:` within a pattern,
/// `[r:`, `[:`, or `|` (optionally `|:`) inside brackets or after another
/// label of a chain; after `v:` that a hint's `INDEX`, `SEEK` or `SCAN`, a
/// label predicate's `WHERE`, `AND`, `OR`, `XOR` or `NOT`, or a `SET` or
/// `REMOVE` of labels comes before; or as `:Name` or `v:Name` opening a string
/// or a code span.
fn in_pattern(t: &[u8], at: usize) -> bool {
    let j = back_spaces(t, at);
    if j == 0 {
        return false;
    }
    // The `|` the name follows, as `|NAME` or `|:NAME`.
    let bar = if t[j - 1] == b'|' {
        Some(j - 1)
    } else if t[j - 1] == b':' {
        let k = back_spaces(t, j - 1);
        (k > 0 && t[k - 1] == b'|').then(|| k - 1)
    } else {
        None
    };
    let Some(bar) = bar else {
        return label_chain(t, j, j == at);
    };
    // Inside brackets when a `[` comes before any `]` on the same line.
    let mut k = bar;
    while k > 0 {
        match t[k - 1] {
            b'[' => return true,
            b']' | b'\n' => break,
            _ => k -= 1,
        }
    }
    // Or another label of a chain, `(v:A|Name)` or `WHERE v:A|:Name`: back
    // over up to eight `Label|` steps to the chain's own colon.
    let mut k = bar;
    for _ in 0..8 {
        k = back_spaces(t, k);
        if k == 0 || !word_char(t[k - 1]) {
            return false;
        }
        while k > 0 && word_char(t[k - 1]) {
            k -= 1;
        }
        k = back_spaces(t, k);
        if k == 0 {
            return false;
        }
        match t[k - 1] {
            b'|' => k -= 1,
            b':' => {
                let c = back_spaces(t, k - 1);
                if c > 0 && t[c - 1] == b'|' {
                    k = c - 1;
                } else {
                    return label_chain(t, k, false);
                }
            }
            _ => return false,
        }
    }
    false
}

/// Whether `word` is a word of Cypher itself: a clause's, an operator's or an
/// administration command's. Quoted in capitals, such a word is the language's
/// (`` `CONTAINS` ``, `expect_word("TO")`), whatever else shares its spelling.
fn cypher_word(word: &[u8]) -> bool {
    const WORDS: &[&str] = &[
        "ALL", "ALTER", "AND", "ANY", "AS", "ASC", "ASCENDING", "BY", "CALL", "CASE", "CONSTRAINT", "CONTAINS",
        "COUNT", "CREATE", "DATABASE", "DELETE", "DENY", "DESC", "DESCENDING", "DETACH", "DISTINCT", "DROP", "ELSE",
        "END", "ENDS", "EXISTS", "FALSE", "FOR", "FOREACH", "FROM", "GRANT", "IF", "IN", "INDEX", "IS", "KEY",
        "LIMIT", "MATCH", "MERGE", "NAMESPACE", "NONE", "NOT", "NULL", "OF", "ON", "OPTIONAL", "OR", "ORDER",
        "PASSWORD", "REMOVE", "REQUIRE", "RETURN", "REVOKE", "ROLE", "ROWS", "SCAN", "SEARCH", "SEEK", "SET", "SHOW",
        "SINGLE", "SKIP", "STARTS", "THEN", "TO", "TRANSACTIONS", "TRUE", "UNION", "UNIQUE", "UNWIND", "USE", "USER",
        "USING", "WHEN", "WHERE", "WITH", "XOR", "YIELD",
    ];
    WORDS.iter().any(|w| w.as_bytes() == word)
}

/// Whether `word` is two or more words in capitals joined by underscores,
/// `HAS_PART`: a spelling prose has no word of, so a listed one is a
/// relationship type wherever it stands.
fn capitals_joined(word: &[u8]) -> bool {
    !word.iter().any(u8::is_ascii_lowercase)
        && word.split(|&c| c == b'_').filter(|p| p.iter().any(u8::is_ascii_uppercase)).count() >= 2
}

/// Whether the word at `s..e` in `t` is the whole of a quoted string or a
/// code span (`'X'`, `"X"`, `` `X` ``, or `\"X\"` inside a Rust string) and
/// stands there as a name: where a `type(..)` or `labels(..)` is asked near it,
/// which is what a statement compares one to; or written in capitals, as a
/// relationship type is and a word of prose is not, unless it is a word of
/// Cypher itself ([`cypher_word`]). Near is `ASKED_NEAR` bytes along its
/// line, and in a Rust source also the string literal or comment it stands in
/// (`within`), up to `ASKED_WITHIN` bytes: a statement written as one long
/// line, or with its list of types broken over several.
fn quoted_as_a_name(t: &[u8], s: usize, e: usize, within: Option<(usize, usize)>) -> bool {
    /// How far along its line a quoted name looks for the `type(` or `labels(`
    /// it is compared to. A statement's list of types is well inside it; a
    /// minified file is one line of megabytes, where "on the same line" would
    /// say nothing.
    const ASKED_NEAR: usize = 200;
    /// How far through the literal or comment it stands in. A statement in a
    /// test is well inside it; a fixture of pages is not searched whole for
    /// every quoted word it holds.
    const ASKED_WITHIN: usize = 2000;
    if s == 0 || !quote(t[s - 1]) {
        return false;
    }
    let q = t[s - 1];
    let closed = t.get(e) == Some(&q) || (t.get(e) == Some(&b'\\') && t.get(e + 1) == Some(&q));
    if !closed {
        return false;
    }
    let word = &t[s..e];
    if word.len() >= 2 && !word.iter().any(u8::is_ascii_lowercase) && !cypher_word(word) {
        return true;
    }
    let near = s.saturating_sub(ASKED_NEAR);
    let mut from = t[near..s].iter().rposition(|&c| c == b'\n').map_or(near, |n| near + n + 1);
    let far = (e + ASKED_NEAR).min(t.len());
    let mut to = t[e..far].iter().position(|&c| c == b'\n').map_or(far, |n| e + n);
    if let Some((a, b)) = within {
        from = from.min(a.max(s.saturating_sub(ASKED_WITHIN)));
        to = to.max(b.min(e + ASKED_WITHIN).min(t.len()));
    }
    let line = &t[from..to];
    [b"type".as_slice(), b"labels"].iter().any(|f| {
        line.windows(f.len() + 1).enumerate().any(|(i, w)| {
            w[..f.len()].eq_ignore_ascii_case(f)
                && w[f.len()] == b'('
                && (i == 0 || !word_char(line[i - 1]))
        })
    })
}

/// The byte ranges of a Rust source's string literals and comments: the only
/// places a generic name can be a label there. Normal, byte and raw strings,
/// character literals and lifetimes, and line and nested block comments.
fn rust_text_spans(t: &[u8]) -> Vec<(usize, usize)> {
    let mut spans = Vec::new();
    let mut i = 0;
    while i < t.len() {
        match t[i] {
            b'/' if t.get(i + 1) == Some(&b'/') => {
                let s = i;
                while i < t.len() && t[i] != b'\n' {
                    i += 1;
                }
                spans.push((s, i));
            }
            b'/' if t.get(i + 1) == Some(&b'*') => {
                let (s, mut depth) = (i, 0usize);
                while i < t.len() {
                    if t[i] == b'/' && t.get(i + 1) == Some(&b'*') {
                        depth += 1;
                        i += 2;
                    } else if t[i] == b'*' && t.get(i + 1) == Some(&b'/') {
                        depth -= 1;
                        i += 2;
                        if depth == 0 {
                            break;
                        }
                    } else {
                        i += 1;
                    }
                }
                spans.push((s, i));
            }
            b'r' if (i == 0 || !word_char(t[i - 1]))
                && matches!(t.get(i + 1), Some(b'"' | b'#')) =>
            {
                let s = i;
                let mut j = i + 1;
                let mut hashes = 0;
                while t.get(j) == Some(&b'#') {
                    hashes += 1;
                    j += 1;
                }
                if t.get(j) != Some(&b'"') {
                    i += 1;
                    continue;
                }
                j += 1;
                loop {
                    if j >= t.len() {
                        break;
                    }
                    if t[j] == b'"'
                        && t[j + 1..]
                            .iter()
                            .take(hashes)
                            .filter(|&&c| c == b'#')
                            .count()
                            == hashes
                    {
                        j += 1 + hashes;
                        break;
                    }
                    j += 1;
                }
                spans.push((s, j));
                i = j;
            }
            b'"' => {
                let s = i;
                i += 1;
                while i < t.len() && t[i] != b'"' {
                    i += if t[i] == b'\\' { 2 } else { 1 };
                }
                i += 1;
                spans.push((s, i.min(t.len())));
            }
            b'\'' => {
                // A character literal (`'x'`, `'\n'`, `'\u{..}'`) is skipped
                // whole; a lifetime (`'a`) only its quote.
                if t.get(i + 1) == Some(&b'\\') {
                    i += 2;
                    while i < t.len() && t[i] != b'\'' {
                        i += 1;
                    }
                    i += 1;
                } else if t.get(i + 2) == Some(&b'\'') {
                    i += 3;
                } else {
                    i += 1;
                }
            }
            _ => i += 1,
        }
    }
    spans
}

/// One listed name found: the line, from 1, the word and its kind.
pub(crate) type Hit = (usize, String, Kind);

/// The listed names `text` holds, by the rules above. `rust` marks a Rust
/// source. `cache` holds each word's digest lookup across files.
pub(crate) fn hits(
    text: &str,
    rust: bool,
    list: &List,
    cache: &mut BTreeMap<String, Option<Kind>>,
) -> Vec<Hit> {
    let t = text.as_bytes();
    let spans = if rust { rust_text_spans(t) } else { Vec::new() };
    let in_text = |at: usize| !rust || spans.iter().any(|&(s, e)| s <= at && at < e);
    let text_of = |at: usize| spans.iter().copied().find(|&(s, e)| s <= at && at < e);
    let mut out = Vec::new();
    let (mut i, mut line) = (0usize, 1usize);
    while i < t.len() {
        let c = t[i];
        if c == b'\n' {
            line += 1;
            i += 1;
            continue;
        }
        if !c.is_ascii_alphabetic() || (i > 0 && word_char(t[i - 1])) {
            i += 1;
            continue;
        }
        let s = i;
        while i < t.len() && word_char(t[i]) {
            i += 1;
        }
        let word = &text[s..i];
        let kind = *cache
            .entry(word.to_string())
            .or_insert_with(|| list.get(&hex(&sha256(word.as_bytes()))).copied());
        match kind {
            Some(Kind::Distinctive) => out.push((line, word.to_string(), Kind::Distinctive)),
            Some(Kind::Generic)
                if in_text(s)
                    && (in_pattern(t, s)
                        || quoted_as_a_name(t, s, i, text_of(s))
                        || capitals_joined(word.as_bytes())) =>
            {
                out.push((line, word.to_string(), Kind::Generic));
            }
            _ => {}
        }
    }
    out
}

/// The fixture: what a sound rule must find, `(text, rust, lines it finds)`.
fn fixture() -> Vec<(String, bool, Vec<usize>)> {
    let (d, g, u, j) = canaries();
    vec![
        // Prose: the distinctive name fails as a word, the generic one only
        // in a pattern, and a longer word holding either is not either.
        // Then the places ledger L-2427 added, a line each: another label of
        // a chain; a string's or a code span's opening `:Name` and `v:Name`;
        // the name a statement compares `type(..)` or `labels(..)` to. Line
        // 10 holds none: a quoted word, a map's entry and a code span's word
        // are prose. Lines 11 and 12 are the single-word relationship type's:
        // quoted whole it fails for its capitals, bare it does not, and in a
        // pattern it fails as any generic name does. Line 13 is the joined
        // one's, which fails wherever it stands.
        (
            format!(
                "a {d} in prose\nan {g} in prose\nMATCH (n:{g})-[:KNOWS|{g}]->(m)\n{d}X {g}Y\n\
                 MATCH (n) USING INDEX n:{g}(k) USING SCAN m:{g} WHERE n:{g} AND NOT m:{g}\n\
                 SET n:{g} REMOVE m:{g} RETURN {{k: {g}}}, n.k:{g}\n\
                 MATCH (m:Known|{g}) WHERE m:Known|:{g} RETURN m\n\
                 a `:{g}` node, and `n:{g}` as a test passes it\n\
                 WHERE type(r) IN ['KNOWS', '{g}'] OR '{g}' IN labels(n)\n\
                 the '{g}' in quotes, \"{g}\", a {{\"kind\": {g}}} and a `{g}` are words\n\
                 '{u}' and \"{u}\" and `{u}` name a type; {u} bare does not\n\
                 (n)-[:{u}]->(m) and [r:KNOWS|{u}]\n\
                 the graph holds 895 {j}, a '{j}' and a {j}X\n"
            ),
            false,
            vec![1, 3, 3, 5, 5, 5, 5, 6, 6, 7, 7, 8, 8, 9, 9, 11, 11, 11, 12, 12, 13, 13],
        ),
        // Rust: a generic name in code is a parameter; in a string or a
        // comment it is a pattern's. A type in capitals fails as an argument
        // (line 6) and behind escaped quotes (line 8), not as an identifier;
        // a label fails as `v:Name` opening a string (line 7) and quoted on a
        // line that asks `type(..)` (line 8), not as a quoted word alone. A
        // joined type fails in a comment and not as a constant's name (line 9).
        // A label quoted in a list broken over lines fails where the literal
        // it stands in asks `labels(..)` (line 11), and not in a literal of its
        // own lines away from one (line 13).
        (
            format!(
                "fn f(o: {g}) {{}}\nlet q = \"MATCH (o:{g}) \\\n  RETURN o\";\n// (x:{g})\nfn h(x: {d}) {{}}\n\
                 g.create_rel(a, \"{u}\", b); let t = {u};\n\
                 let p = \"n:{g}\"; let k = (\"kind\", \"{g}\");\n\
                 assert_eq!(q(\"RETURN type(r) = \\\"{u}\\\", 'x'\"), 1); // type(r) is '{g}'\n\
                 const {j}: u8 = 0; // 895 {j}\n\
                 let w = \"WHERE any(l IN labels(n) WHERE l IN [\n  'Known', '{g}'])\";\n\
                 let names = [\n    \"{g}\",\n];\n"
            ),
            true,
            vec![2, 4, 5, 6, 7, 8, 8, 9, 11],
        ),
    ]
}

/// Read the tree under `root` against `list`. Returns how many files were
/// read and `path:line` findings.
pub(crate) fn scan(root: &Path, list: &List) -> (usize, Vec<String>) {
    fn walk(root: &Path, dir: &Path, out: &mut Vec<PathBuf>) {
        let Ok(entries) = fs::read_dir(dir) else {
            return;
        };
        for e in entries.flatten() {
            let p = e.path();
            let rel = p
                .strip_prefix(root)
                .map(|r| r.to_string_lossy().replace('\\', "/"))
                .unwrap_or_default();
            if NOT_READ.iter().any(|n| rel == *n) {
                continue;
            }
            if p.is_dir() {
                let name = p.file_name().and_then(|s| s.to_str()).unwrap_or("");
                if !matches!(name, "target" | ".git" | ".lore" | "node_modules") {
                    walk(root, &p, out);
                }
            } else if p
                .extension()
                .and_then(|s| s.to_str())
                .is_some_and(|x| EXTS.contains(&x))
            {
                out.push(p);
            }
        }
    }
    let mut files = Vec::new();
    walk(root, root, &mut files);
    files.sort();
    let mut cache = BTreeMap::new();
    let (mut read, mut found) = (0usize, Vec::new());
    for f in &files {
        let Ok(text) = fs::read_to_string(f) else {
            continue;
        };
        read += 1;
        let rel = f
            .strip_prefix(root)
            .map(|r| r.to_string_lossy().replace('\\', "/"))
            .unwrap_or_default();
        let rust = rel.ends_with(".rs");
        for (line, word, kind) in hits(&text, rust, list, &mut cache) {
            let how = match kind {
                Kind::Distinctive => "a foreign name",
                Kind::Generic => "a foreign name as a label or type",
            };
            found.push(format!("{rel}:{line}: {how}, `{word}`"));
        }
    }
    (read, found)
}

/// The rule, for the hygiene gate.
pub(crate) fn stay_out(root: &Path, findings: &mut Vec<String>) -> String {
    let list_path = root.join(LIST_FILE);
    let Ok(text) = fs::read_to_string(&list_path) else {
        if root.join(PRIVATE_MARK).exists() {
            findings.push(format!(
                "{LIST_FILE} is missing beside {PRIVATE_MARK}: the foreign-names rule has no list, and a rule with \
                 no list finds nothing"
            ));
            return "foreign names: NO LIST".to_string();
        }
        return "foreign names: no list (a published tree)".to_string();
    };
    let list = match parse_list(&text) {
        Ok(l) => l,
        Err(e) => {
            findings.push(format!("{LIST_FILE}: {e}"));
            return "foreign names: the list does not parse".to_string();
        }
    };
    let (d, g, u, j) = canaries();
    if list.get(&hex(&sha256(d.as_bytes()))) != Some(&Kind::Distinctive)
        || [g, u, j]
            .iter()
            .any(|n| list.get(&hex(&sha256(n.as_bytes()))) != Some(&Kind::Generic))
    {
        findings.push(format!(
            "{LIST_FILE} lacks its canaries' digests: it is not the list this rule was written against"
        ));
    }
    let mut cache = BTreeMap::new();
    for (text, rust, want) in fixture() {
        let got: Vec<usize> = hits(&text, rust, &list, &mut cache)
            .iter()
            .map(|h| h.0)
            .collect();
        if got != want {
            findings.push(format!(
                "the foreign-names rule found lines {got:?} in its fixture where {want:?} hold a name: it would \
                 certify nothing"
            ));
        }
    }
    let (read, found) = scan(root, &list);
    if read < 300 {
        findings.push(format!(
            "the foreign-names rule read {read} file(s), too few to be the tree's"
        ));
    }
    let names: BTreeSet<&str> = found.iter().filter_map(|f| f.rsplit('`').nth(1)).collect();
    let (n, names) = (found.len(), names.len());
    findings.extend(found.into_iter().map(|f| {
        format!("{f}: rename it to its synthetic name (L-2405), or name a test's own label")
    }));
    format!(
        "foreign names: {} digests, {read} file(s), {n} hit(s) of {names} name(s)",
        list.len()
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The FIPS 180-4 vectors.
    #[test]
    fn sha256_answers_the_fips_vectors() {
        assert_eq!(
            hex(&sha256(b"")),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
        assert_eq!(
            hex(&sha256(b"abc")),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        assert_eq!(
            hex(&sha256(
                b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq"
            )),
            "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1"
        );
    }

    /// The fixture finds what it should under a list of the canaries alone.
    #[test]
    fn the_fixture_holds_under_the_canaries() {
        let (d, g, u, j) = canaries();
        let list = parse_list(&format!(
            "d {}\ng {}\ng {}\ng {}\n",
            hex(&sha256(d.as_bytes())),
            hex(&sha256(g.as_bytes())),
            hex(&sha256(u.as_bytes())),
            hex(&sha256(j.as_bytes()))
        ))
        .expect("parse");
        let mut cache = BTreeMap::new();
        for (text, rust, want) in fixture() {
            let got: Vec<usize> = hits(&text, rust, &list, &mut cache)
                .iter()
                .map(|h| h.0)
                .collect();
            assert_eq!(got, want, "in {text:?}");
        }
    }

    /// A list that does not parse, or parses empty, is refused.
    #[test]
    fn a_bad_list_is_refused() {
        assert!(parse_list("").is_err());
        assert!(parse_list("# only a comment\n").is_err());
        assert!(parse_list("x 00\n").is_err());
        assert!(parse_list(&format!("d {}\n", "A".repeat(64))).is_err());
    }
}
