//! `cargo xtask capi-abi` — the header is the source's, and the ABI's version
//! moves when the ABI does.
//!
//! # What it holds
//!
//! Three checked-in files under `crates/engram-capi/`, each rendered from
//! source by this gate and compared with what is checked in:
//!
//! * `include/engram.h` — every exported function's prototype under its
//!   documentation, the constants, the error codes, the handle types.
//! * `abi/abi-<major>.txt` — one line for every function, constant and type:
//!   the snapshot the next change is judged against.
//! * `abi/error-codes.txt` — `name = number` for every error code.
//!
//! Without `--bless` the gate fails on any difference. With it, it rewrites
//! them — unless the change breaks a rule:
//!
//! * a function, constant or type ADDED needs a higher minor version;
//! * one REMOVED, or whose signature or value CHANGED, needs a higher major
//!   version;
//! * a parameter RENAMED needs a higher major version or a declaration that
//!   it is only a rename (`--renamed old=new`), and two parameters REORDERED
//!   need the major version whatever is declared — names are all that tell
//!   two parameters of one type apart;
//! * an error code is never renumbered and never removed, whatever the
//!   version.
//!
//! The rules are applied against the checked-in snapshot, so a bless is
//! refused when the header is checked in and the snapshot, or the error
//! codes, are not: with nothing to judge against it would accept anything.
//! `--bless --init` records a first baseline without judging — only while
//! the version is the first (0.1) and the crate's manifest says it is not
//! published.
//!
//! # Two scans, and why
//!
//! The header is rendered from a LINE scan that reads one spelling of an
//! export: the line `#[unsafe(no_mangle)]`, then the signature. A scan that
//! reads one spelling is blind to every other — `#[unsafe(no_mangle)]` with
//! a comment after it, `#[unsafe(export_name = "…")]`, the attribute spread
//! over lines or inside `cfg_attr` — and a function exported that way would
//! be in the library and not in the header, with the gate passing. So a
//! second scan, over TOKENS, counts every attribute that exports in any
//! spelling, and the two must agree. The same reasoning refuses a file of
//! exports under `#![cfg]`, and a `mod exports_x;` under `#[cfg]` or
//! `#[path]`: each makes the header a description of some other build.
//!
//! # Why the header is generated
//!
//! A header written by hand is a second copy of every signature, and the
//! two copies disagree silently: C does not check a declaration against a
//! definition in another language. A prototype one argument short compiles,
//! links and reads garbage. So there is one copy — the Rust source — and the
//! header is a rendering of it.
//!
//! # Why it is a text scan, and what that costs
//!
//! This crate has no dependencies, so it cannot parse Rust; and a gate that
//! built the C ABI in order to check it would fail for reasons unrelated to
//! what it checks. The price is that the exports must be written in a shape
//! a scan can read: longhand, one function at a time, over a CLOSED
//! vocabulary of types. That is a constraint worth having on its own — the
//! vocabulary is exactly what makes the ABI callable from every language —
//! and a type outside it is REFUSED here, never guessed at.
//!
//! The rules prove themselves on embedded fixtures on every run, in both
//! directions: an export in the vocabulary renders to the prototype it
//! should, one outside it is refused, and each kind of snapshot change is
//! judged the way it must be.

use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::fs;
use std::path::Path;

use crate::GateResult;
use crate::hygiene::{RustToken, rust_tokens};

const CRATE: &str = "crates/engram-capi";
const FFI: &str = "crates/engram-capi/src/ffi";
const CONSTS: &str = "crates/engram-capi/src/safe/consts.rs";
const ERRORS: &str = "crates/engram/src/error.rs";
const HEADER: &str = "crates/engram-capi/include/engram.h";
const CODES: &str = "crates/engram-capi/abi/error-codes.txt";

/// The files that hold exports, in the order the header presents them. A
/// file of exports that is not here is a finding: the header would not have
/// its functions.
const SECTIONS: &[(&str, &str)] = &[
    ("exports_library.rs", "The library"),
    ("exports_errors.rs", "Errors"),
    ("exports_options.rs", "Options"),
    ("exports_database.rs", "Databases"),
    ("exports_session.rs", "Sessions and transactions"),
    ("exports_result.rs", "Results"),
    ("exports_read.rs", "Reading values"),
    ("exports_write.rs", "Writing values"),
    ("exports_graph.rs", "Typed graph operations"),
    ("exports_server.rs", "Serving over Bolt"),
    ("exports_tools.rs", "Offline tools"),
];

/// The scalars of the vocabulary, as Rust writes them and as C does.
const SCALARS: &[(&str, &str)] = &[
    ("u8", "uint8_t"),
    ("i32", "int32_t"),
    ("u32", "uint32_t"),
    ("i64", "int64_t"),
    ("u64", "uint64_t"),
    ("f64", "double"),
    ("usize", "size_t"),
];

// ─── What is parsed ─────────────────────────────────────────────────────────

/// A parameter list: each parameter's C type, and its name.
type Params = Vec<(String, String)>;

/// A function of the host's that the ABI takes.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Callback {
    /// The C name of its type.
    name: &'static str,
    /// The C return type.
    ret: &'static str,
    /// The heading it stands under in the header.
    title: &'static str,
    params: Params,
    docs: Vec<String>,
}

/// The callbacks there are: the Rust name of each one's type, its C name, its
/// return type as Rust writes it and as C does, and its heading.
const CALLBACKS: &[(&str, &str, Option<&str>, &str, &str)] = &[
    ("EngramLogCallback", "engram_log_callback", None, "void", "The log callback"),
    ("EngramEmbedCallback", "engram_embed_callback", Some("i32"), "int32_t", "The embedding callback"),
];

/// A canary for the error codes: what it is, the codes after the change, and
/// whether the change is one the rule allows.
type CodeCase = (&'static str, Vec<(String, u32)>, bool);

#[derive(Debug, Clone, PartialEq, Eq)]
struct Function {
    name: String,
    /// The C return type.
    ret: String,
    /// `(C type, name)`.
    params: Vec<(String, String)>,
    docs: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct Constant {
    name: String,
    /// The rendered C value.
    value: String,
    docs: Vec<String>,
    /// The heading it sits under, when it is the first under one.
    heading: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct Alias {
    /// The C name.
    name: String,
    docs: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct Code {
    /// The stable lower-case name.
    name: String,
    number: u32,
    docs: Vec<String>,
    heading: Option<String>,
}

#[derive(Debug, Default)]
struct Source {
    preamble: Vec<String>,
    aliases: Vec<Alias>,
    callbacks: Vec<Callback>,
    constants: Vec<Constant>,
    codes: Vec<Code>,
    /// `(title, the file's own documentation, its functions)`.
    sections: Vec<(String, Vec<String>, Vec<Function>)>,
}

impl Source {
    fn functions(&self) -> impl Iterator<Item = &Function> {
        self.sections.iter().flat_map(|(_, _, functions)| functions)
    }

    fn constant(&self, name: &str) -> Option<&str> {
        self.constants.iter().find(|c| c.name == name).map(|c| c.value.as_str())
    }

    fn version(&self) -> Option<(u32, u32)> {
        let part = |name: &str| self.constant(name)?.trim_start_matches("UINT32_C(").trim_end_matches(')').parse().ok();
        Some((part("ENGRAM_ABI_MAJOR")?, part("ENGRAM_ABI_MINOR")?))
    }
}

// ─── Reading Rust, as far as this needs to ──────────────────────────────────

/// A `///` or `//!` line's text, without its marker.
fn doc_text<'a>(line: &'a str, marker: &str) -> Option<&'a str> {
    let rest = line.trim_start().strip_prefix(marker)?;
    Some(rest.strip_prefix(' ').unwrap_or(rest))
}

/// `EngramDatabase` → `engram_database`.
fn snake(camel: &str) -> String {
    let mut out = String::new();
    for (i, ch) in camel.chars().enumerate() {
        if ch.is_ascii_uppercase() && i > 0 {
            out.push('_');
        }
        out.push(ch.to_ascii_lowercase());
    }
    out
}

fn ident(t: Option<&(RustToken, usize)>) -> Option<&str> {
    match t {
        Some((RustToken::Ident(w), _)) => Some(w.as_str()),
        _ => None,
    }
}

fn punct(t: Option<&(RustToken, usize)>, ch: char) -> bool {
    matches!(t, Some((RustToken::Punct(c), _)) if *c == ch)
}

/// The vocabulary: a Rust type, as tokens, to its C type — or a refusal.
/// `aliases` is Rust name → C name for the handle types.
fn c_type(ty: &[(RustToken, usize)], aliases: &BTreeMap<String, String>) -> Result<String, String> {
    let scalar = |w: &str| SCALARS.iter().find(|(rust, _)| *rust == w).map(|(_, c)| (*c).to_string());
    let named = |w: &str| scalar(w).or_else(|| aliases.get(w).cloned());
    let words: Vec<String> = ty
        .iter()
        .map(|(t, _)| match t {
            RustToken::Ident(w) => w.clone(),
            RustToken::Punct(c) => c.to_string(),
            RustToken::Str(s) => format!("\"{s}\""),
        })
        .collect();
    let words: Vec<&str> = words.iter().map(String::as_str).collect();
    let refused = || {
        format!(
            "`{}` is outside the ABI's vocabulary: the scalars u8 i32 u32 i64 u64 f64 usize, `*const u8`, `*const \
             f32`, `*mut` of a scalar or a handle, `*mut *const u8`, `*mut c_void`, a handle type, and the \
             callbacks",
            words.join(" ")
        )
    };
    match words.as_slice() {
        [w] => CALLBACKS
            .iter()
            .find(|(rust, ..)| rust == w)
            .map(|(_, c, ..)| (*c).to_string())
            .or_else(|| named(w))
            .ok_or_else(refused),
        ["*", "const", "u8"] => Ok("const uint8_t *".to_string()),
        ["*", "const", "f32"] => Ok("const float *".to_string()),
        ["*", "mut", "c_void"] => Ok("void *".to_string()),
        ["*", "mut", w] => named(w).map(|c| format!("{c} *")).ok_or_else(refused),
        ["*", "mut", "*", "const", "u8"] => Ok("const uint8_t **".to_string()),
        _ => Err(refused()),
    }
}

/// What a callback may take besides the vocabulary: arrays of the library's
/// it reads, and room of the library's it writes numbers to. Never an
/// export's, which hands a caller no array of pointers and takes no room for
/// floats.
fn callback_type(ty: &[(RustToken, usize)], aliases: &BTreeMap<String, String>) -> Result<String, String> {
    let star = |i: usize| punct(ty.get(i), '*');
    let word = |i: usize| ident(ty.get(i));
    if ty.len() == 5 && star(0) && word(1) == Some("const") && star(2) && word(3) == Some("const") && word(4) == Some("u8")
    {
        return Ok("const uint8_t *const *".to_string());
    }
    if ty.len() == 3 && star(0) && word(1) == Some("const") && word(2) == Some("usize") {
        return Ok("const size_t *".to_string());
    }
    if ty.len() == 3 && star(0) && word(1) == Some("mut") && word(2) == Some("f32") {
        return Ok("float *".to_string());
    }
    c_type(ty, aliases)
}

/// A parameter list's tokens — what is between the parentheses — as
/// `(C type, name)`.
fn params(tokens: &[(RustToken, usize)], aliases: &BTreeMap<String, String>) -> Result<Params, String> {
    params_by(tokens, aliases, c_type)
}

/// Reads one type's tokens, by the aliases there are.
type TypeReader = fn(&[(RustToken, usize)], &BTreeMap<String, String>) -> Result<String, String>;

/// [`params`], each type read by `read`.
fn params_by(
    tokens: &[(RustToken, usize)],
    aliases: &BTreeMap<String, String>,
    read: TypeReader,
) -> Result<Params, String> {
    let mut out = Vec::new();
    let mut i = 0;
    while i < tokens.len() {
        let Some(name) = ident(tokens.get(i)) else {
            return Err("a parameter that does not begin with its name".to_string());
        };
        if !punct(tokens.get(i + 1), ':') {
            return Err(format!("parameter `{name}` has no type"));
        }
        let start = i + 2;
        let mut end = start;
        let mut depth = 0i32;
        while end < tokens.len() {
            match tokens[end].0 {
                RustToken::Punct('(' | '<' | '[') => depth += 1,
                RustToken::Punct(')' | '>' | ']') => depth -= 1,
                RustToken::Punct(',') if depth == 0 => break,
                _ => {}
            }
            end += 1;
        }
        let ty = read(&tokens[start..end], aliases).map_err(|e| format!("parameter `{name}`: {e}"))?;
        out.push((ty, name.to_string()));
        i = end + 1;
    }
    Ok(out)
}

/// The index of the bracket closing the one at `open`.
fn closing(tokens: &[(RustToken, usize)], open: usize) -> usize {
    crate::hygiene::matching(tokens, open)
}

/// One export's signature text — from `pub` to its `{` — as a function.
fn signature(text: &str, docs: Vec<String>, aliases: &BTreeMap<String, String>) -> Result<Function, String> {
    let tokens = rust_tokens(text);
    let header = ident(tokens.first()) == Some("pub")
        && ident(tokens.get(1)) == Some("unsafe")
        && ident(tokens.get(2)) == Some("extern")
        && matches!(tokens.get(3), Some((RustToken::Str(abi), _)) if abi == "C")
        && ident(tokens.get(4)) == Some("fn");
    let Some(name) = ident(tokens.get(5)).filter(|_| header) else {
        return Err("an export is written `pub unsafe extern \"C\" fn name(…)`".to_string());
    };
    let name = name.to_string();
    if !name.starts_with("engram_") {
        return Err(format!("export `{name}`: every symbol begins `engram_`"));
    }
    if !punct(tokens.get(6), '(') {
        return Err(format!("export `{name}` has no parameter list"));
    }
    let close = closing(&tokens, 6);
    let params = params(&tokens[7..close], aliases).map_err(|e| format!("export `{name}`: {e}"))?;
    let rest = &tokens[close + 1..];
    let ret = if punct(rest.first(), '-') && punct(rest.get(1), '>') {
        let end = rest.iter().position(|(t, _)| *t == RustToken::Punct('{')).unwrap_or(rest.len());
        match rest[2..end].iter().map(|(t, _)| t).collect::<Vec<_>>().as_slice() {
            [RustToken::Ident(w)] if w == "i32" => "int32_t".to_string(),
            [RustToken::Ident(w)] if w == "u32" => "uint32_t".to_string(),
            _ => {
                return Err(format!(
                    "export `{name}` returns something other than `i32` (a status) or `u32` (the version)"
                ));
            }
        }
    } else {
        return Err(format!("export `{name}` returns nothing: every function returns a status"));
    };
    if docs.is_empty() {
        return Err(format!("export `{name}` has no documentation: its comment is the header's"));
    }
    if !docs.iter().any(|l| l.trim() == "# Safety") {
        return Err(format!(
            "export `{name}` has no `# Safety` section: what it assumes of its pointers is part of the header"
        ));
    }
    Ok(Function {
        name,
        ret,
        params,
        docs,
    })
}

/// The one line an export's attribute is written as.
const EXPORT_ATTRIBUTE: &str = "#[unsafe(no_mangle)]";

/// The words that make a function a symbol of the library, however the
/// attribute holding them is spelled.
const EXPORT_WORDS: &[&str] = &["no_mangle", "export_name"];

/// Every attribute in `tokens`, as the indices of its `[` and its `]`, and
/// whether it is an inner one (`#![…]`).
fn attributes(tokens: &[(RustToken, usize)]) -> Vec<(usize, usize, bool)> {
    let mut out = Vec::new();
    let mut i = 0;
    while i < tokens.len() {
        if punct(tokens.get(i), '#') {
            let inner = punct(tokens.get(i + 1), '!');
            let open = if inner { i + 2 } else { i + 1 };
            if punct(tokens.get(open), '[') {
                let close = closing(tokens, open);
                out.push((open, close, inner));
                i = close + 1;
                continue;
            }
        }
        i += 1;
    }
    out
}

/// The symbols a file exports, read from its TOKENS: for every attribute
/// that holds `no_mangle` or `export_name` — however it is written, on one
/// line or several, bare or inside `unsafe(…)` or `cfg_attr(…)` — the line
/// it is on, and the name of the function after it (or the name the
/// attribute itself gives).
///
/// This is the scan that cannot be written around. The header is rendered
/// from the LINE scan in [`exports`], which reads one exact spelling; this
/// one counts what is there, so that an export in any other spelling is a
/// finding rather than a function the header silently does not have.
fn exported_symbols(text: &str) -> Vec<(usize, String)> {
    let tokens = rust_tokens(text);
    let mut out = Vec::new();
    for (open, close, _) in attributes(&tokens) {
        let word = (open + 1..close).find(|&i| EXPORT_WORDS.iter().any(|w| ident(tokens.get(i)) == Some(w)));
        let Some(word) = word else {
            continue;
        };
        let line = tokens.get(open).map_or(0, |t| t.1);
        // `export_name = "symbol"` names the symbol itself.
        if let (Some("export_name"), Some((RustToken::Str(name), _))) = (ident(tokens.get(word)), tokens.get(word + 2)) {
            out.push((line, name.clone()));
            continue;
        }
        // Otherwise it is the function the attribute is on.
        let named = (close + 1..tokens.len())
            .find(|&i| ident(tokens.get(i)) == Some("fn"))
            .and_then(|i| ident(tokens.get(i + 1)));
        out.push((line, named.unwrap_or("?").to_string()));
    }
    out
}

/// Every export in one file's text, and the file's own documentation.
/// Findings are returned beside what was read: a file with one bad export
/// still yields its good ones, so every problem is reported at once.
fn exports(text: &str, aliases: &BTreeMap<String, String>) -> (Vec<String>, Vec<Function>, Vec<String>) {
    let lines: Vec<&str> = text.lines().collect();
    let module_docs: Vec<String> = lines
        .iter()
        .map_while(|l| doc_text(l, "//!"))
        .map(str::to_string)
        .collect();
    let mut functions = Vec::new();
    let mut findings = Vec::new();
    let mut docs: Vec<String> = Vec::new();
    let mut gated = false;
    // How many exports the line scan read, in the one spelling it reads.
    let mut read = 0usize;

    // A whole file of exports under a condition: every function in it is
    // one some builds do not have.
    let tokens = rust_tokens(text);
    for (open, close, inner) in attributes(&tokens) {
        if inner && (open + 1..close).any(|i| matches!(ident(tokens.get(i)), Some("cfg" | "cfg_attr"))) {
            findings.push(format!(
                "line {}: the whole file is under `#![cfg(…)]`: the header would declare functions some builds \
                 do not have",
                tokens.get(open).map_or(0, |t| t.1)
            ));
        }
    }

    let mut i = 0;
    while i < lines.len() {
        let line = lines[i].trim();
        if let Some(doc) = doc_text(line, "///") {
            docs.push(doc.to_string());
            i += 1;
            continue;
        }
        // Asked BEFORE an attribute is stepped over as "another attribute":
        // an export written any other way than the one line this scan reads
        // would otherwise pass as an attribute it has nothing to say about.
        if line != EXPORT_ATTRIBUTE && !line.starts_with("//") && EXPORT_WORDS.iter().any(|w| line.contains(w)) {
            findings.push(format!(
                "line {}: an export written other than as the line `{EXPORT_ATTRIBUTE}`: the scan that renders \
                 the header would not see it, and the header would not declare it",
                i + 1
            ));
            docs.clear();
            gated = false;
            i += 1;
            continue;
        }
        if line == EXPORT_ATTRIBUTE {
            read += 1;
            // The signature: every line up to the one that opens the body.
            let mut sig = String::new();
            let mut j = i + 1;
            while j < lines.len() {
                sig.push_str(lines[j]);
                sig.push('\n');
                if lines[j].trim_end().ends_with('{') {
                    break;
                }
                j += 1;
            }
            if gated {
                findings.push(format!(
                    "line {}: an export under `#[cfg(…)]`: the header would declare a function some builds do \
                     not have",
                    i + 1
                ));
            } else {
                match signature(&sig, std::mem::take(&mut docs), aliases) {
                    Ok(f) => functions.push(f),
                    Err(e) => findings.push(format!("line {}: {e}", i + 1)),
                }
            }
            docs.clear();
            gated = false;
            i = j + 1;
            continue;
        }
        if line.starts_with("#[") {
            // Another attribute on the item being documented.
            if line.starts_with("#[cfg") {
                gated = true;
            }
            i += 1;
            continue;
        }
        docs.clear();
        gated = false;
        i += 1;
    }

    // The two scans must agree on how many exports there are. The token
    // scan counts every attribute that exports, in any spelling; the line
    // scan read only the one spelling. A difference is an export the header
    // does not have.
    let found = exported_symbols(text);
    if found.len() != read {
        let names: Vec<String> = found.iter().map(|(line, name)| format!("`{name}` (line {line})")).collect();
        findings.push(format!(
            "the file holds {} export attribute(s) — {} — and {read} were read as the line `{EXPORT_ATTRIBUTE}`: \
             the others are exports the header would not declare",
            found.len(),
            names.join(", ")
        ));
    }
    (module_docs, functions, findings)
}

/// What is wrong with how the ffi module declares its files of exports:
/// each must be there, once, as a bare `mod name;` — no `#[cfg]`, which
/// would make every function in it one some builds do not have, and no
/// `#[path]`, which would make the file this gate reads not the file that
/// is compiled.
fn export_modules(module: &str) -> Vec<String> {
    let tokens = rust_tokens(module);
    let mut findings = Vec::new();
    // Every `mod name;` or `mod name {`: for each declaration, the first
    // word of every attribute directly on it.
    let mut declared: BTreeMap<String, Vec<Vec<String>>> = BTreeMap::new();
    let attributes = attributes(&tokens);
    for i in 0..tokens.len() {
        let (Some("mod"), Some(name)) = (ident(tokens.get(i)), ident(tokens.get(i + 1))) else {
            continue;
        };
        if !punct(tokens.get(i + 2), ';') && !punct(tokens.get(i + 2), '{') {
            continue;
        }
        // Back over the visibility — `pub`, `pub(crate)` — to where the
        // item begins, then over each attribute that ends just before it.
        let mut at = i;
        while at > 0
            && (matches!(ident(tokens.get(at - 1)), Some("pub" | "crate" | "super" | "in"))
                || punct(tokens.get(at - 1), '(')
                || punct(tokens.get(at - 1), ')'))
        {
            at -= 1;
        }
        let mut on_it = Vec::new();
        while let Some((open, close, _)) = attributes.iter().find(|(_, close, _)| *close + 1 == at) {
            let word = (*open + 1..*close).find_map(|j| ident(tokens.get(j)));
            on_it.push(word.unwrap_or("?").to_string());
            // The `#` precedes the `[`.
            at = open.saturating_sub(1);
        }
        declared.entry(name.to_string()).or_default().push(on_it);
    }
    for (file, _) in SECTIONS {
        let stem = file.trim_end_matches(".rs");
        match declared.get(stem).map(Vec::as_slice) {
            None => findings.push(format!(
                "{FFI}/mod.rs: no `mod {stem};`: the header declares the functions of {file}, and the library \
                 would not have them"
            )),
            Some([bare]) if bare.is_empty() => {}
            Some([on_it]) => findings.push(format!(
                "{FFI}/mod.rs: `mod {stem};` is under the attribute(s) {on_it:?}: a file of exports is declared as \
                 a bare `mod {stem};` — a `#[cfg]` on it makes every function in it one some builds do not have, \
                 and a `#[path]` makes the file this gate reads not the file that is compiled"
            )),
            Some(several) => findings.push(format!(
                "{FFI}/mod.rs: `mod {stem}` is declared {} times: a file of exports is declared once",
                several.len()
            )),
        }
    }
    findings
}

/// A literal, as C writes it at type `ty` — or a refusal.
fn c_literal(ty: &str, literal: &str) -> Result<String, String> {
    let digits = literal.replace('_', "");
    let (negative, magnitude) = match digits.strip_prefix('-') {
        Some(rest) => (true, rest),
        None => (false, digits.as_str()),
    };
    let numeric = if let Some(hex) = magnitude.strip_prefix("0x") {
        !hex.is_empty() && hex.chars().all(|c| c.is_ascii_hexdigit())
    } else {
        !magnitude.is_empty() && magnitude.chars().all(|c| c.is_ascii_digit())
    };
    if !numeric {
        return Err(format!(
            "`{literal}` is not a plain number: a constant's value is written out, never computed, so that the \
             header's is the same one"
        ));
    }
    match (ty, negative) {
        ("i32", false) => Ok(magnitude.to_string()),
        ("i32", true) => Ok(format!("(-{magnitude})")),
        ("u32", false) => Ok(format!("UINT32_C({magnitude})")),
        ("u64", false) => Ok(format!("UINT64_C({magnitude})")),
        ("u32" | "u64", true) => Err(format!("`{literal}` is negative and its type is unsigned")),
        _ => Err(format!("a constant of type `{ty}`: the header knows i32, u32 and u64")),
    }
}

/// The heading a `// ── Title ───` line is.
fn heading(line: &str) -> Option<String> {
    let rest = line.trim().strip_prefix("// ──")?;
    let title = rest.trim_matches(|c: char| c == '─' || c.is_whitespace());
    (!title.is_empty()).then(|| title.to_string())
}

/// Every `pub const ENGRAM_…` in the constants file.
fn constants(text: &str) -> (Vec<Constant>, Vec<String>) {
    let mut out = Vec::new();
    let mut findings = Vec::new();
    let mut docs: Vec<String> = Vec::new();
    let mut pending_heading = None;
    for (n, line) in text.lines().enumerate() {
        let t = line.trim();
        if let Some(doc) = doc_text(t, "///") {
            docs.push(doc.to_string());
            continue;
        }
        if let Some(title) = heading(t) {
            pending_heading = Some(title);
            docs.clear();
            continue;
        }
        if let Some(rest) = t.strip_prefix("pub const ") {
            let parsed = rest.split_once(':').and_then(|(name, rest)| {
                let (ty, value) = rest.split_once('=')?;
                Some((name.trim(), ty.trim(), value.trim().strip_suffix(';')?.trim()))
            });
            match parsed {
                Some((name, ty, value)) if name.starts_with("ENGRAM_") => match c_literal(ty, value) {
                    Ok(value) if !docs.is_empty() => out.push(Constant {
                        name: name.to_string(),
                        value,
                        docs: std::mem::take(&mut docs),
                        heading: pending_heading.take(),
                    }),
                    Ok(_) => findings.push(format!("{CONSTS}:{}: `{name}` has no documentation", n + 1)),
                    Err(e) => findings.push(format!("{CONSTS}:{}: `{name}`: {e}", n + 1)),
                },
                Some((name, _, _)) => findings.push(format!(
                    "{CONSTS}:{}: the public constant `{name}` does not begin `ENGRAM_`",
                    n + 1
                )),
                None => findings.push(format!(
                    "{CONSTS}:{}: a public constant not written `pub const NAME: type = literal;` on one line",
                    n + 1
                )),
            }
        }
        docs.clear();
    }
    (out, findings)
}

/// The handle types: `pub type EngramX = u64;` in the ffi module's root.
fn aliases(text: &str) -> (Vec<Alias>, BTreeMap<String, String>, Vec<String>) {
    let mut out = Vec::new();
    let mut map = BTreeMap::new();
    let mut findings = Vec::new();
    let mut docs: Vec<String> = Vec::new();
    for (n, line) in text.lines().enumerate() {
        let t = line.trim();
        if let Some(doc) = doc_text(t, "///") {
            docs.push(doc.to_string());
            continue;
        }
        if let Some(rest) = t.strip_prefix("pub type ") {
            match rest.split_once('=').map(|(name, ty)| (name.trim(), ty.trim())) {
                Some((name, "u64;")) if name.starts_with("Engram") => {
                    let c = snake(name);
                    map.insert(name.to_string(), c.clone());
                    out.push(Alias {
                        name: c,
                        docs: std::mem::take(&mut docs),
                    });
                }
                _ => findings.push(format!(
                    "{FFI}/mod.rs:{}: a handle type is written `pub type EngramName = u64;`",
                    n + 1
                )),
            }
        }
        docs.clear();
    }
    (out, map, findings)
}

/// A callback's parameters and documentation, from its
/// `pub type rust = Option<unsafe extern "C" fn(…)>;`, or with `-> returns`.
fn callback(
    text: &str,
    aliases: &BTreeMap<String, String>,
    rust: &str,
    returns: Option<&str>,
) -> Result<(Params, Vec<String>), String> {
    let lines: Vec<&str> = text.lines().collect();
    let declared = format!("pub type {rust} ");
    let Some(at) = lines.iter().position(|l| l.trim_start().starts_with(&declared)) else {
        return Err(format!("no `pub type {rust}` in the callback module"));
    };
    let docs: Vec<String> = lines[..at]
        .iter()
        .rev()
        .map_while(|l| doc_text(l, "///"))
        .map(str::to_string)
        .collect::<Vec<_>>()
        .into_iter()
        .rev()
        .collect();
    let mut decl = String::new();
    for line in &lines[at..] {
        decl.push_str(line);
        decl.push('\n');
        if line.trim_end().ends_with(';') {
            break;
        }
    }
    let tokens = rust_tokens(&decl);
    // pub type EngramLogCallback = Option < unsafe extern "C" fn ( … ) > ;
    // and with a return type, -> i32 before the `>`.
    let shape = punct(tokens.get(3), '=')
        && ident(tokens.get(4)) == Some("Option")
        && punct(tokens.get(5), '<')
        && ident(tokens.get(6)) == Some("unsafe")
        && ident(tokens.get(7)) == Some("extern")
        && matches!(tokens.get(8), Some((RustToken::Str(abi), _)) if abi == "C")
        && ident(tokens.get(9)) == Some("fn")
        && punct(tokens.get(10), '(');
    if !shape {
        return Err(format!("`{rust}` is written `Option<unsafe extern \"C\" fn(…)>`"));
    }
    let close = closing(&tokens, 10);
    let mut end = close + 1;
    if let Some(ty) = returns {
        let it_does = punct(tokens.get(end), '-') && punct(tokens.get(end + 1), '>') && ident(tokens.get(end + 2)) == Some(ty);
        if !it_does {
            return Err(format!("`{rust}` does not return `{ty}`"));
        }
        end += 3;
        // A comma may follow, where the type is spread over lines.
        end += usize::from(punct(tokens.get(end), ','));
    }
    if !punct(tokens.get(end), '>') {
        return Err(format!("`{rust}` returns something else than it is known to"));
    }
    Ok((params_by(&tokens[11..close], aliases, callback_type)?, docs))
}

/// The library's error codes: each variant of `ErrorCode`, its number, its
/// documentation, and the stable name `name()` gives it.
fn codes(text: &str) -> (Vec<Code>, Vec<String>) {
    let mut findings = Vec::new();
    let lines: Vec<&str> = text.lines().collect();
    let Some(start) = lines.iter().position(|l| l.trim() == "pub enum ErrorCode {") else {
        return (Vec::new(), vec![format!("{ERRORS}: no `pub enum ErrorCode {{`")]);
    };
    // variant → (number, docs, heading)
    let mut variants: Vec<(String, u32, Vec<String>, Option<String>)> = Vec::new();
    let mut docs: Vec<String> = Vec::new();
    let mut pending_heading = None;
    for line in &lines[start + 1..] {
        let t = line.trim();
        if t == "}" {
            break;
        }
        if let Some(doc) = doc_text(t, "///") {
            docs.push(doc.to_string());
            continue;
        }
        if let Some(title) = heading(t) {
            pending_heading = Some(title);
            continue;
        }
        if t.starts_with("//") || t.is_empty() {
            continue;
        }
        match t.strip_suffix(',').and_then(|v| v.split_once('=')) {
            Some((variant, number)) => match number.trim().parse::<u32>() {
                Ok(number) => variants.push((
                    variant.trim().to_string(),
                    number,
                    std::mem::take(&mut docs),
                    pending_heading.take(),
                )),
                Err(_) => findings.push(format!("{ERRORS}: `{t}` has no number")),
            },
            None => findings.push(format!("{ERRORS}: `{t}` in ErrorCode is not `Variant = number,`")),
        }
    }
    // variant → name, from the `name()` match.
    let mut names: BTreeMap<String, String> = BTreeMap::new();
    for line in &lines {
        let t = line.trim();
        if let Some(rest) = t.strip_prefix("ErrorCode::") {
            if let Some((variant, name)) = rest.split_once("=>") {
                let name = name.trim().trim_end_matches(',').trim();
                if let Some(name) = name.strip_prefix('"').and_then(|n| n.strip_suffix('"')) {
                    names.insert(variant.trim().to_string(), name.to_string());
                }
            }
        }
    }
    let mut out = Vec::new();
    for (variant, number, docs, heading) in variants {
        match names.get(&variant) {
            Some(name) => out.push(Code {
                name: name.clone(),
                number,
                docs,
                heading,
            }),
            None => findings.push(format!("{ERRORS}: `ErrorCode::{variant}` has no name in `name()`")),
        }
    }
    let mut seen_numbers = BTreeMap::new();
    let mut seen_names = BTreeMap::new();
    for code in &out {
        if let Some(other) = seen_numbers.insert(code.number, code.name.clone()) {
            findings.push(format!("{ERRORS}: {} is the number of both `{other}` and `{}`", code.number, code.name));
        }
        if seen_names.insert(code.name.clone(), code.number).is_some() {
            findings.push(format!("{ERRORS}: the name `{}` is used twice", code.name));
        }
    }
    (out, findings)
}

// ─── Rendering ──────────────────────────────────────────────────────────────

/// A C header is ASCII: a compiler reading it in some other code page warns
/// on anything else, and a warning is an error where a C ABI is built with
/// them on. The punctuation documentation uses is transliterated; anything
/// else is refused.
fn ascii(text: &str) -> Result<String, String> {
    let mut out = String::with_capacity(text.len());
    for (n, line) in text.lines().enumerate() {
        for ch in line.chars() {
            match ch {
                c if c.is_ascii() => out.push(c),
                '—' | '–' => out.push('-'),
                '‘' | '’' => out.push('\''),
                '“' | '”' => out.push('"'),
                '…' => out.push_str("..."),
                '×' => out.push('x'),
                '→' => out.push_str("->"),
                other => {
                    return Err(format!(
                        "line {}: U+{:04X} (`{other}`) is not ASCII and has no transliteration: reword the \
                         documentation it came from",
                        n + 1,
                        other as u32
                    ));
                }
            }
        }
        out.push('\n');
    }
    Ok(out)
}

/// Documentation, as the lines of a C comment's body. A code fence's markers
/// are dropped, a heading is underlined, and a rustdoc link is its text.
fn comment_lines(docs: &[String]) -> Vec<String> {
    let mut out = Vec::new();
    let mut fenced = false;
    for line in docs {
        let t = line.trim_end();
        if t.trim_start().starts_with("```") {
            fenced = !fenced;
            continue;
        }
        if fenced {
            // A table or an example: set in from the prose around it.
            out.push(if t.is_empty() { String::new() } else { format!("    {t}") });
            continue;
        }
        if let Some(title) = t.strip_prefix("# ") {
            out.push(title.to_string());
            out.push("-".repeat(title.chars().count()));
            continue;
        }
        out.push(t.replace("[`", "`").replace("`]", "`"));
    }
    while out.last().is_some_and(|l| l.is_empty()) {
        out.pop();
    }
    out
}

fn comment(docs: &[String], out: &mut String) {
    let lines = comment_lines(docs);
    if lines.is_empty() {
        return;
    }
    out.push_str("/*\n");
    for line in lines {
        if line.is_empty() {
            out.push_str(" *\n");
        } else {
            let _ = writeln!(out, " * {line}");
        }
    }
    out.push_str(" */\n");
}

fn banner(title: &str, out: &mut String) {
    let _ = writeln!(out, "\n/* ---- {title} {} */\n", "-".repeat(66usize.saturating_sub(title.len())));
}

/// One parameter, as C declares it: no space between a `*` and the name.
fn param((ty, name): &(String, String)) -> String {
    if ty.ends_with('*') { format!("{ty}{name}") } else { format!("{ty} {name}") }
}

fn param_list(params: &[(String, String)]) -> String {
    if params.is_empty() {
        return "void".to_string();
    }
    params.iter().map(param).collect::<Vec<_>>().join(", ")
}

/// A function's prototype, on one line.
fn prototype(f: &Function) -> String {
    format!("{} {}({});", f.ret, f.name, param_list(&f.params))
}

fn callback_typedef(c: &Callback) -> String {
    format!("typedef {} (*{})({});", c.ret, c.name, param_list(&c.params))
}

/// The header.
fn header(source: &Source) -> Result<String, String> {
    let mut out = String::new();
    out.push_str("/*\n * engram.h\n *\n");
    out.push_str(" * GENERATED by `cargo xtask capi-abi --bless` from the Rust source under\n");
    out.push_str(" * crates/engram-capi/src. Do not edit it: change the source, and bless again.\n *\n");
    for line in comment_lines(&source.preamble) {
        if line.is_empty() {
            out.push_str(" *\n");
        } else {
            let _ = writeln!(out, " * {line}");
        }
    }
    out.push_str(" */\n\n#ifndef ENGRAM_H\n#define ENGRAM_H\n\n#include <stddef.h>\n#include <stdint.h>\n\n");
    out.push_str("#ifdef __cplusplus\nextern \"C\" {\n#endif\n\n");
    out.push_str("/* Functions are imported from the shared library. */\n");
    out.push_str("#if defined(_WIN32)\n#define ENGRAM_API __declspec(dllimport)\n#else\n#define ENGRAM_API\n#endif\n");

    banner("Handles", &mut out);
    for alias in &source.aliases {
        comment(&alias.docs, &mut out);
        let _ = writeln!(out, "typedef uint64_t {};\n", alias.name);
    }

    banner("Constants", &mut out);
    for constant in &source.constants {
        if let Some(title) = &constant.heading {
            let _ = writeln!(out, "/* {title} */\n");
        }
        comment(&constant.docs, &mut out);
        let _ = writeln!(out, "#define {} {}\n", constant.name, constant.value);
    }

    banner("Error codes", &mut out);
    out.push_str("/*\n * What a function returns when it fails. A code is assigned once and never\n");
    out.push_str(" * reused; new ones are added. A code's category - whose mistake it was, and\n");
    out.push_str(" * whether trying again can help - is what engram_status_category answers\n");
    out.push_str(" * for it: ask, rather than work it out from the number.\n */\n\n");
    for code in &source.codes {
        if let Some(title) = &code.heading {
            let _ = writeln!(out, "/* {title} */\n");
        }
        comment(&code.docs, &mut out);
        let _ = writeln!(out, "#define ENGRAM_ERR_{} {}\n", code.name.to_ascii_uppercase(), code.number);
    }

    for c in &source.callbacks {
        banner(c.title, &mut out);
        comment(&c.docs, &mut out);
        let _ = writeln!(out, "{}", callback_typedef(c));
    }

    for (title, docs, functions) in &source.sections {
        banner(title, &mut out);
        comment(docs, &mut out);
        out.push('\n');
        for f in functions {
            comment(&f.docs, &mut out);
            let one_line = format!("ENGRAM_API {}", prototype(f));
            if one_line.len() <= 100 {
                let _ = writeln!(out, "{one_line}\n");
            } else {
                let _ = writeln!(out, "ENGRAM_API {} {}(", f.ret, f.name);
                let last = f.params.len().saturating_sub(1);
                for (i, p) in f.params.iter().enumerate() {
                    let _ = writeln!(out, "    {}{}", param(p), if i == last { ");" } else { "," });
                }
                out.push('\n');
            }
        }
    }
    out.push_str("#ifdef __cplusplus\n}\n#endif\n\n#endif /* ENGRAM_H */\n");
    if source_has_comment_end(source) {
        return Err("a documentation comment contains `*/`, which would end the C comment it is rendered in".into());
    }
    ascii(&out)
}

fn source_has_comment_end(source: &Source) -> bool {
    let has = |docs: &[String]| docs.iter().any(|l| l.contains("*/"));
    has(&source.preamble)
        || source.callbacks.iter().any(|c| has(&c.docs))
        || source.aliases.iter().any(|a| has(&a.docs))
        || source.constants.iter().any(|c| has(&c.docs))
        || source.codes.iter().any(|c| has(&c.docs))
        || source.sections.iter().any(|(_, docs, fs)| has(docs) || fs.iter().any(|f| has(&f.docs)))
}

/// The snapshot: the version, then one line for everything the ABI is.
fn snapshot(source: &Source) -> Result<String, String> {
    let Some((major, minor)) = source.version() else {
        return Err("ENGRAM_ABI_MAJOR and ENGRAM_ABI_MINOR are not both plain u32 constants".into());
    };
    let mut entries: Vec<String> = Vec::new();
    for c in &source.constants {
        entries.push(format!("const {} {}", c.name, c.value));
    }
    for c in &source.codes {
        entries.push(format!("const ENGRAM_ERR_{} {}", c.name.to_ascii_uppercase(), c.number));
    }
    for a in &source.aliases {
        entries.push(format!("type {} uint64_t", a.name));
    }
    for c in &source.callbacks {
        entries.push(format!("callback {}", callback_typedef(c)));
    }
    for f in source.functions() {
        entries.push(format!("fn {}", prototype(f)));
    }
    entries.sort();
    let mut out = String::new();
    out.push_str("# Engram's C ABI, as `cargo xtask capi-abi --bless` last recorded it: every\n");
    out.push_str("# function, constant and type, one a line. The gate judges the next change\n");
    out.push_str("# against this file: an addition needs a higher minor version, and a removal\n");
    out.push_str("# or a changed signature or value a higher major one. Do not edit it.\n");
    let _ = writeln!(out, "abi {major}.{minor}");
    for e in entries {
        out.push_str(&e);
        out.push('\n');
    }
    Ok(out)
}

fn codes_file(source: &Source) -> String {
    let mut out = String::new();
    out.push_str("# Engram's error codes: name = number, as the library's ErrorCode has them.\n");
    out.push_str("# Append-only. A code is never renumbered and never removed: a program\n");
    out.push_str("# compiled against one of these numbers must mean the same thing by it for\n");
    out.push_str("# ever. `cargo xtask capi-abi` refuses anything else. Do not edit it.\n");
    for c in &source.codes {
        let _ = writeln!(out, "{} = {}", c.name, c.number);
    }
    out
}

// ─── Judging a change ───────────────────────────────────────────────────────

/// A snapshot, as the judge reads it: the version, and for every entry a
/// key (its kind and name) and its signature — parameter NAMES included.
///
/// # Why a name is judged
///
/// To a C caller a parameter is its position, so a rename alone changes no
/// caller. But the names are also the only thing that distinguishes two
/// parameters of one type, and a snapshot that dropped them cannot see the
/// change that matters most: `(uint64_t start, uint64_t end)` becoming
/// `(uint64_t end, uint64_t start)` has the same types in the same order,
/// compiles in every caller, and is wrong in every caller. So a changed
/// name is a change. It is let through only when the major version rises,
/// or when it is declared to be a rename and nothing else (`--renamed
/// old=new`) — and a "rename" to a name another parameter of the same
/// function already had is a reorder, which no declaration covers.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Snapshot {
    version: (u32, u32),
    entries: BTreeMap<String, String>,
}

/// Whether a snapshot entry is a function's or a callback's: one whose
/// signature is a parameter list.
fn has_parameters(key: &str) -> bool {
    key.starts_with("function ") || CALLBACKS.iter().any(|(_, c, ..)| key.strip_prefix("type ") == Some(*c))
}

/// `const uint8_t *statement` → `const uint8_t *`.
fn without_name(param: &str) -> String {
    let p = param.trim();
    if p == "void" {
        return p.to_string();
    }
    p.trim_end_matches(|c: char| c.is_ascii_alphanumeric() || c == '_').trim_end().to_string()
}

/// `const uint8_t *statement` → `statement`.
fn name_of(param: &str) -> &str {
    let p = param.trim();
    if p == "void" {
        return "";
    }
    let start = p
        .rfind(|c: char| !(c.is_ascii_alphanumeric() || c == '_'))
        .map_or(0, |i| i + 1);
    &p[start..]
}

/// The parameters of a signature as the snapshot holds it: what is between
/// its last pair of parentheses.
fn parameters(signature: &str) -> Vec<&str> {
    let (Some(open), Some(close)) = (signature.rfind('('), signature.rfind(')')) else {
        return Vec::new();
    };
    signature[open + 1..close].split(',').map(str::trim).collect()
}

/// A signature with its parameter names removed: what a caller's compiler
/// checks.
fn types_only(signature: &str) -> String {
    let head = signature.rfind('(').map_or(signature, |open| &signature[..open]);
    let types: Vec<String> = parameters(signature).into_iter().map(without_name).collect();
    format!("{head}({})", types.join(", "))
}

/// What is wrong with the parameter names of `now`, against `was`, when the
/// two have the same types: every name that changed must be a declared
/// rename, and to a name the function did not already have.
fn renames_wrong(key: &str, was: &str, now: &str, renamed: &[(String, String)]) -> Vec<String> {
    let (old, new) = (parameters(was), parameters(now));
    let old_names: Vec<&str> = old.iter().map(|p| name_of(p)).collect();
    let mut wrong = Vec::new();
    for (position, (before, after)) in old.iter().zip(&new).enumerate() {
        let (a, b) = (name_of(before), name_of(after));
        if a == b {
            continue;
        }
        if old_names.contains(&b) {
            wrong.push(format!(
                "{key}: parameter {} was `{a}` and is now `{b}`, a name ANOTHER parameter of it had: its \
                 parameters were REORDERED. Their types are the same, so every caller still compiles and now \
                 passes them the wrong way round. No `--renamed` covers that: raise ENGRAM_ABI_MAJOR, or put \
                 them back",
                position + 1
            ));
        } else if !renamed.iter().any(|(from, to)| from == a && to == b) {
            wrong.push(format!(
                "{key}: parameter {} was `{a}` and is now `{b}`, and the major version is still the same. A \
                 parameter is its position, so a rename alone breaks no caller — but a name is all that tells \
                 two parameters of one type apart, so it is not assumed to be only a rename. If it is, bless \
                 with `--renamed {a}={b}`; if its meaning changed, raise ENGRAM_ABI_MAJOR",
                position + 1
            ));
        }
    }
    wrong
}

fn parse_snapshot(text: &str) -> Result<Snapshot, String> {
    let mut version = None;
    let mut entries = BTreeMap::new();
    for line in text.lines() {
        let t = line.trim();
        if t.is_empty() || t.starts_with('#') {
            continue;
        }
        if let Some(v) = t.strip_prefix("abi ") {
            let parsed = v.split_once('.').and_then(|(a, b)| Some((a.parse().ok()?, b.parse().ok()?)));
            version = Some(parsed.ok_or_else(|| format!("`{t}` is not `abi MAJOR.MINOR`"))?);
        } else if let Some(rest) = t.strip_prefix("const ") {
            let (name, value) = rest.split_once(' ').ok_or_else(|| format!("`{t}` is not `const NAME VALUE`"))?;
            // The version constants ARE the version: judged as such, not as
            // values that changed.
            if name != "ENGRAM_ABI_MAJOR" && name != "ENGRAM_ABI_MINOR" {
                entries.insert(format!("constant {name}"), value.to_string());
            }
        } else if let Some(rest) = t.strip_prefix("type ") {
            let (name, ty) = rest.split_once(' ').ok_or_else(|| format!("`{t}` is not `type NAME TYPE`"))?;
            entries.insert(format!("type {name}"), ty.to_string());
        } else if let Some(rest) = t.strip_prefix("fn ").or_else(|| t.strip_prefix("callback ")) {
            let open = rest.rfind('(').ok_or_else(|| format!("`{t}` has no parameter list"))?;
            let close = rest.rfind(')').ok_or_else(|| format!("`{t}` has no parameter list"))?;
            // Names and all: see [`Snapshot`].
            let params: Vec<&str> = rest[open + 1..close].split(',').map(str::trim).collect();
            let (key, head) = if t.starts_with("fn ") {
                let head = rest[..open].trim();
                let name = head.rsplit(' ').next().unwrap_or(head);
                (format!("function {name}"), head.trim_end_matches(name).trim().to_string())
            } else {
                // typedef RETURNS (*NAME) — what it returns is judged too.
                let (returns, name) = rest[..open]
                    .trim()
                    .strip_suffix(')')
                    .and_then(|head| head.split_once("(*"))
                    .ok_or_else(|| format!("`{t}` is not `callback typedef TYPE (*NAME)(…);`"))?;
                (format!("type {name}"), returns.trim().to_string())
            };
            entries.insert(key, format!("{head} ({})", params.join(", ")));
        } else {
            return Err(format!("`{t}` is not a line of a snapshot"));
        }
    }
    Ok(Snapshot {
        version: version.ok_or("the snapshot has no `abi MAJOR.MINOR` line")?,
        entries,
    })
}

/// What is wrong with going from `old` to `new`. Empty when the change is
/// one the version allows. `renamed` is the parameter renames the caller
/// declared (`--renamed old=new`).
fn judge(old: &Snapshot, new: &Snapshot, renamed: &[(String, String)]) -> Vec<String> {
    let mut wrong = Vec::new();
    if new.version < old.version {
        wrong.push(format!(
            "the ABI's version went backwards, from {}.{} to {}.{}",
            old.version.0, old.version.1, new.version.0, new.version.1
        ));
        return wrong;
    }
    let major_bumped = new.version.0 > old.version.0;
    let bumped = new.version > old.version;
    for (key, signature) in &old.entries {
        match new.entries.get(key) {
            None if !major_bumped => wrong.push(format!(
                "{key} was REMOVED, and the major version is still {}: a program built against {}.{} calls it. \
                 Raise ENGRAM_ABI_MAJOR, or put it back",
                new.version.0, old.version.0, old.version.1
            )),
            // The same types under other names: a rename, or a reorder.
            Some(now)
                if now != signature
                    && !major_bumped
                    && has_parameters(key)
                    && types_only(now) == types_only(signature) =>
            {
                wrong.extend(renames_wrong(key, signature, now, renamed));
            }
            Some(now) if now != signature && !major_bumped => wrong.push(format!(
                "{key} CHANGED from `{signature}` to `{now}`, and the major version is still {}: a program \
                 built against the old one calls it wrongly. Raise ENGRAM_ABI_MAJOR, or add a new name instead",
                new.version.0
            )),
            _ => {}
        }
    }
    for key in new.entries.keys() {
        if !old.entries.contains_key(key) && !bumped {
            wrong.push(format!(
                "{key} was ADDED, and the version is still {}.{}: a program that needs it cannot tell a library \
                 that has it from one that does not. Raise ENGRAM_ABI_MINOR",
                new.version.0, new.version.1
            ));
        }
    }
    wrong
}

/// What is wrong with the error codes going from the checked-in file to
/// `now`: a code renumbered or removed. Additions are never wrong here.
fn judge_codes(old: &str, now: &[(String, u32)]) -> Vec<String> {
    let mut wrong = Vec::new();
    for line in old.lines() {
        let t = line.trim();
        if t.is_empty() || t.starts_with('#') {
            continue;
        }
        let Some((name, number)) = t.split_once('=').map(|(a, b)| (a.trim(), b.trim())) else {
            wrong.push(format!("`{t}` in {CODES} is not `name = number`"));
            continue;
        };
        match now.iter().find(|(n, _)| n == name) {
            None => wrong.push(format!(
                "the error code `{name}` ({number}) was REMOVED: a code is never removed — a program compiled \
                 against it still tests for it"
            )),
            Some((_, n)) if n.to_string() != number => wrong.push(format!(
                "the error code `{name}` was RENUMBERED from {number} to {n}: a code's number is assigned once \
                 and never changes, whatever the version"
            )),
            Some(_) => {}
        }
    }
    wrong
}

// ─── The gate ───────────────────────────────────────────────────────────────

fn read(root: &Path, rel: &str, findings: &mut Vec<String>) -> String {
    fs::read_to_string(root.join(rel)).unwrap_or_else(|e| {
        findings.push(format!("{rel}: could not be read ({e})"));
        String::new()
    })
}

/// Everything the three files are rendered from.
fn parse(root: &Path, findings: &mut Vec<String>) -> Source {
    let mut source = Source::default();
    let module = read(root, &format!("{FFI}/mod.rs"), findings);
    source.preamble = module.lines().map_while(|l| doc_text(l, "//!")).map(str::to_string).collect();
    let (handle_types, alias_map, found) = aliases(&module);
    source.aliases = handle_types;
    findings.extend(found);
    findings.extend(export_modules(&module));

    let called = read(root, &format!("{FFI}/callback.rs"), findings);
    for &(rust, name, returns, ret, title) in CALLBACKS {
        match callback(&called, &alias_map, rust, returns) {
            Ok((params, docs)) => source.callbacks.push(Callback {
                name,
                ret,
                title,
                params,
                docs,
            }),
            Err(e) => findings.push(format!("{FFI}/callback.rs: {e}")),
        }
    }

    let (consts, found) = constants(&read(root, CONSTS, findings));
    source.constants = consts;
    findings.extend(found);

    let (error_codes, found) = codes(&read(root, ERRORS, findings));
    source.codes = error_codes;
    findings.extend(found);

    for (file, title) in SECTIONS {
        let rel = format!("{FFI}/{file}");
        let (docs, functions, found) = exports(&read(root, &rel, findings), &alias_map);
        findings.extend(found.into_iter().map(|f| format!("{rel}: {f}")));
        source.sections.push(((*title).to_string(), docs, functions));
    }

    // A file of exports the header does not have, and an export that is not
    // in a file of exports.
    let mut others = Vec::new();
    crate::rust_files(&root.join(FFI), &mut others);
    for path in others {
        let name = path.file_name().and_then(|n| n.to_str()).unwrap_or("").to_string();
        if SECTIONS.iter().any(|(file, _)| *file == name) {
            continue;
        }
        let rel = format!("{FFI}/{name}");
        if name.starts_with("exports_") {
            findings.push(format!(
                "{rel}: a file of exports that is not in this gate's SECTIONS: the header would not declare its \
                 functions"
            ));
            continue;
        }
        let Ok(text) = fs::read_to_string(&path) else {
            findings.push(format!("{rel}: could not be read, so its exports were not checked"));
            continue;
        };
        // By tokens: an export in ANY spelling, not only the one the header
        // is rendered from.
        let exported: Vec<String> = exported_symbols(&text).into_iter().map(|(_, name)| name).collect();
        if exported.is_empty() {
            continue;
        }
        // A test's export: the module is compiled only for tests, and its
        // symbols say what they are.
        let stem = name.trim_end_matches(".rs");
        let test_only = module.contains(&format!("#[cfg(test)]\nmod {stem};"));
        for symbol in exported {
            if !test_only || !symbol.starts_with("engram_test_") {
                findings.push(format!(
                    "{rel}: `{symbol}` is exported from outside the files of exports. Only a test's export may \
                     be — in a module declared `#[cfg(test)]`, named `engram_test_…` — because the header does \
                     not declare it"
                ));
            }
        }
    }

    let mut names = BTreeMap::new();
    for f in source.functions() {
        if names.insert(f.name.clone(), ()).is_some() {
            findings.push(format!("`{}` is exported twice", f.name));
        }
    }
    source
}

/// The first line at which two texts differ, for a finding that says where.
fn first_difference(checked_in: &str, rendered: &str) -> String {
    let (mut a, mut b) = (checked_in.lines(), rendered.lines());
    let mut n = 1;
    loop {
        match (a.next(), b.next()) {
            (Some(x), Some(y)) if x == y => n += 1,
            (Some(x), Some(y)) => return format!("line {n}: checked in `{x}`, the source renders `{y}`"),
            (Some(x), None) => return format!("line {n}: checked in `{x}`, and the source renders nothing there"),
            (None, Some(y)) => return format!("line {n}: nothing is checked in there, and the source renders `{y}`"),
            (None, None) => return "they differ only in their line endings".to_string(),
        }
    }
}

/// The checked-in snapshot of the highest major version, if there is one.
fn checked_in_snapshot(root: &Path) -> Option<(String, String)> {
    let dir = root.join(CRATE).join("abi");
    let mut best: Option<(u32, String)> = None;
    for entry in fs::read_dir(dir).ok()?.flatten() {
        let name = entry.file_name().to_string_lossy().into_owned();
        let Some(major) = name.strip_prefix("abi-").and_then(|n| n.strip_suffix(".txt")).and_then(|n| n.parse().ok())
        else {
            continue;
        };
        if best.as_ref().is_none_or(|(m, _)| major > *m) {
            best = Some((major, name));
        }
    }
    let (_, name) = best?;
    let rel = format!("{CRATE}/abi/{name}");
    let text = fs::read_to_string(root.join(&rel)).ok()?;
    Some((rel, text))
}

/// A function in the vocabulary, as source.
const FIXTURE_GOOD: &str = r##"//! A section.

/// Does a thing.
///
/// # Safety
///
/// As the header says.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn engram_fixture(
    session: EngramSession,
    text: *const u8,
    text_len: usize,
    vector: *const f32,
    flags: u32,
    when: i64,
    ratio: f64,
    flag: i32,
    byte: u8,
    user: *mut c_void,
    callback: EngramLogCallback,
    text_out: *mut *const u8,
    len_out: *mut usize,
    result_out: *mut EngramResult,
    error_out: *mut EngramError,
) -> i32 {
    guard::status(0, || Ok(()))
}
"##;

const FIXTURE_GOOD_PROTOTYPE: &str = "int32_t engram_fixture(engram_session session, const uint8_t *text, size_t text_len, const float \
*vector, uint32_t flags, int64_t when, double ratio, int32_t flag, uint8_t byte, void *user, engram_log_callback \
callback, const uint8_t **text_out, size_t *len_out, engram_result *result_out, engram_error *error_out);";

/// Exports outside the vocabulary, or outside the shape: each is refused.
const FIXTURE_BAD: &str = r##"/// A boolean is not in the vocabulary.
///
/// # Safety
///
/// None.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn engram_bad_bool(flag: bool) -> i32 {
    guard::status(0, || Ok(()))
}

/// Nor is a C string.
///
/// # Safety
///
/// None.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn engram_bad_cstr(text: *const c_char) -> i32 {
    guard::status(0, || Ok(()))
}

/// Nor a reference, nor a struct by value.
///
/// # Safety
///
/// None.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn engram_bad_ref(text: &str, options: Options) -> i32 {
    guard::status(0, || Ok(()))
}

/// Nor a pointer to a float that can be written.
///
/// # Safety
///
/// None.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn engram_bad_out(out: *mut f32) -> i32 {
    guard::status(0, || Ok(()))
}

/// A function returns a status.
///
/// # Safety
///
/// None.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn engram_bad_return(x: u64) -> *const u8 {
    guard::value(std::ptr::null(), || std::ptr::null())
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn engram_bad_undocumented(x: u64) -> i32 {
    guard::status(0, || Ok(()))
}

/// No safety section.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn engram_bad_no_safety(x: u64) -> i32 {
    guard::status(0, || Ok(()))
}

/// A symbol that is not the library's.
///
/// # Safety
///
/// None.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn other_prefix(x: u64) -> i32 {
    guard::status(0, || Ok(()))
}

/// An export some builds do not have.
///
/// # Safety
///
/// None.
#[cfg(feature = "extra")]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn engram_bad_gated(x: u64) -> i32 {
    guard::status(0, || Ok(()))
}

/// The attribute with a comment after it: not the line the scan reads.
///
/// # Safety
///
/// None.
#[unsafe(no_mangle)] // exported
pub unsafe extern "C" fn engram_bad_trailing_comment(x: u64) -> i32 {
    guard::status(0, || Ok(()))
}

/// Exported under another name, by another attribute.
///
/// # Safety
///
/// None.
#[unsafe(export_name = "engram_bad_other_name")]
pub unsafe extern "C" fn renamed_on_the_way_out(x: u64) -> i32 {
    guard::status(0, || Ok(()))
}

/// The attribute spread over lines.
///
/// # Safety
///
/// None.
#[unsafe(
    no_mangle
)]
pub unsafe extern "C" fn engram_bad_spread(x: u64) -> i32 {
    guard::status(0, || Ok(()))
}

/// Exported only in some builds, in one attribute.
///
/// # Safety
///
/// None.
#[cfg_attr(feature = "extra", unsafe(no_mangle))]
pub unsafe extern "C" fn engram_bad_conditional(x: u64) -> i32 {
    guard::status(0, || Ok(()))
}
"##;

/// What the scan must say about [`FIXTURE_BAD`]: for each export, in order,
/// the REASON it is refused — a fragment of the finding — and then the one
/// finding that the two scans disagree. Matching the reason and not only
/// the count is what makes each fixture a canary for ITS rule: a scan that
/// refused all of them for one wrong reason would refuse the same number.
const FIXTURE_BAD_REASONS: &[&str] = &[
    "parameter `flag`: `bool` is outside the ABI's vocabulary",
    "parameter `text`: `* const c_char` is outside the ABI's vocabulary",
    "parameter `text`: `& str` is outside the ABI's vocabulary",
    "parameter `out`: `* mut f32` is outside the ABI's vocabulary",
    "`engram_bad_return` returns something other than `i32`",
    "`engram_bad_undocumented` has no documentation",
    "`engram_bad_no_safety` has no `# Safety` section",
    "`other_prefix`: every symbol begins `engram_`",
    "an export under `#[cfg(…)]`",
    "an export written other than as the line `#[unsafe(no_mangle)]`",
    "an export written other than as the line `#[unsafe(no_mangle)]`",
    "an export written other than as the line `#[unsafe(no_mangle)]`",
    "an export written other than as the line `#[unsafe(no_mangle)]`",
    "the file holds 13 export attribute(s)",
];

/// A file of exports that is, as a whole, in only some builds.
const FIXTURE_GATED_FILE: &str = "//! A section.\n#![cfg(feature = \"extra\")]\n";

fn fixture_aliases() -> BTreeMap<String, String> {
    ["EngramSession", "EngramResult", "EngramError"]
        .into_iter()
        .map(|n| (n.to_string(), snake(n)))
        .collect()
}

const SNAP_OLD: &str = "abi 0.1\nconst ENGRAM_X 1\nfn int32_t engram_a(uint64_t session, const uint8_t *text, \
size_t text_len);\nfn int32_t engram_b(uint64_t session);\ntype engram_session uint64_t\n";

/// A snapshot with two parameters of one type, and the callback: what the
/// rules about NAMES are proved on.
const SNAP_PAIR: &str = "abi 0.1\ncallback typedef void (*engram_log_callback)(void *user, int32_t level);\nfn \
int32_t engram_r(uint64_t session, uint64_t start, uint64_t end);\n";

/// A change to a parameter's name, judged: what it is, the snapshot before
/// and after, the renames declared, and whether it must be allowed.
type NameCase = (&'static str, &'static str, &'static str, &'static [(&'static str, &'static str)], bool);

/// The canaries, counted as they are run: how many rules were tried, and
/// what each failure was. Counted here rather than declared in a constant,
/// so that the number the gate prints is the number it ran.
#[derive(Default)]
struct Proved {
    tried: usize,
    failed: Vec<String>,
}

impl Proved {
    fn check(&mut self, held: bool, otherwise: impl FnOnce() -> String) {
        self.tried += 1;
        if !held {
            self.failed.push(otherwise());
        }
    }
}

/// The ffi module's root, declaring every file of exports as it should.
fn fixture_module() -> String {
    SECTIONS
        .iter()
        .map(|(file, _)| format!("mod {};\n", file.trim_end_matches(".rs")))
        .collect()
}

/// The canaries: every way a change is judged, on embedded snapshots.
fn canaries() -> Proved {
    let mut proved = Proved::default();
    let aliases = fixture_aliases();

    let (docs, functions, findings) = exports(FIXTURE_GOOD, &aliases);
    let rendered = functions.first().map(prototype).unwrap_or_default();
    proved.check(
        findings.is_empty() && functions.len() == 1 && rendered == FIXTURE_GOOD_PROTOTYPE && docs == ["A section."],
        || {
            format!(
                "an export over the whole vocabulary must render to `{FIXTURE_GOOD_PROTOTYPE}` with no finding; \
                 it rendered `{rendered}` with {findings:?}"
            )
        },
    );

    // Each bad export is refused, and for ITS reason.
    let (_, functions, findings) = exports(FIXTURE_BAD, &aliases);
    proved.check(functions.is_empty(), || {
        format!("no export of the bad fixture may be rendered, and {} were", functions.len())
    });
    proved.check(findings.len() == FIXTURE_BAD_REASONS.len(), || {
        format!(
            "the bad fixture must be refused {} times, and was {} times: {findings:?}",
            FIXTURE_BAD_REASONS.len(),
            findings.len()
        )
    });
    for (reason, finding) in FIXTURE_BAD_REASONS.iter().zip(&findings) {
        proved.check(finding.contains(reason), || {
            format!("a bad export must be refused because `{reason}`, and the finding was `{finding}`")
        });
    }
    let symbols: Vec<String> = exported_symbols(FIXTURE_BAD).into_iter().map(|(_, name)| name).collect();
    proved.check(
        symbols.contains(&"engram_bad_other_name".to_string()) && symbols.contains(&"engram_bad_spread".to_string()),
        || format!("an export under `export_name`, or spread over lines, must be found by its tokens: {symbols:?}"),
    );

    // A whole file under a condition.
    let (_, _, findings) = exports(FIXTURE_GATED_FILE, &aliases);
    proved.check(
        findings.len() == 1 && findings[0].contains("the whole file is under `#![cfg(…)]`"),
        || format!("a file of exports under `#![cfg]` must be refused as that, and was: {findings:?}"),
    );

    // How the ffi module declares its files of exports.
    let good = fixture_module();
    proved.check(export_modules(&good).is_empty(), || {
        format!("every file of exports declared bare must pass: {:?}", export_modules(&good))
    });
    let module_cases: &[(&str, String, &str)] = &[
        (
            "a file of exports declared under `#[cfg]`",
            good.replace("mod exports_tools;", "#[cfg(feature = \"extra\")]\nmod exports_tools;"),
            "`mod exports_tools;` is under the attribute(s) [\"cfg\"]",
        ),
        (
            "a file of exports declared with `#[path]`",
            good.replace("mod exports_read;", "#[path = \"elsewhere.rs\"]\npub(crate) mod exports_read;"),
            "`mod exports_read;` is under the attribute(s) [\"path\"]",
        ),
        (
            "a file of exports not declared",
            good.replace("mod exports_graph;\n", ""),
            "no `mod exports_graph;`",
        ),
        (
            "a file of exports declared twice",
            format!("{good}#[cfg(test)]\nmod exports_write {{}}\n"),
            "`mod exports_write` is declared 2 times",
        ),
    ];
    for (what, module, reason) in module_cases {
        let found = export_modules(module);
        proved.check(found.len() == 1 && found[0].contains(reason), || {
            format!("{what} must be refused because `{reason}`, and the findings were {found:?}")
        });
    }

    // Parameter names: a rename is a change unless declared, and a reorder
    // is one whatever is declared.
    let name_cases: &[NameCase] = &[
        (
            "a parameter renamed and not declared",
            SNAP_PAIR,
            "abi 0.1\ncallback typedef void (*engram_log_callback)(void *user, int32_t level);\nfn int32_t \
             engram_r(uint64_t session, uint64_t from, uint64_t end);\n",
            &[],
            false,
        ),
        (
            "a parameter renamed and declared",
            SNAP_PAIR,
            "abi 0.1\ncallback typedef void (*engram_log_callback)(void *user, int32_t level);\nfn int32_t \
             engram_r(uint64_t session, uint64_t from, uint64_t end);\n",
            &[("start", "from")],
            true,
        ),
        (
            "two parameters of one type swapped",
            SNAP_PAIR,
            "abi 0.1\ncallback typedef void (*engram_log_callback)(void *user, int32_t level);\nfn int32_t \
             engram_r(uint64_t session, uint64_t end, uint64_t start);\n",
            &[],
            false,
        ),
        (
            "two parameters of one type swapped, and declared as two renames",
            SNAP_PAIR,
            "abi 0.1\ncallback typedef void (*engram_log_callback)(void *user, int32_t level);\nfn int32_t \
             engram_r(uint64_t session, uint64_t end, uint64_t start);\n",
            &[("start", "end"), ("end", "start")],
            false,
        ),
        (
            "two parameters of one type swapped with a major version",
            SNAP_PAIR,
            "abi 1.0\ncallback typedef void (*engram_log_callback)(void *user, int32_t level);\nfn int32_t \
             engram_r(uint64_t session, uint64_t end, uint64_t start);\n",
            &[],
            true,
        ),
        (
            "a parameter of the callback renamed and not declared",
            SNAP_PAIR,
            "abi 0.1\ncallback typedef void (*engram_log_callback)(void *context, int32_t level);\nfn int32_t \
             engram_r(uint64_t session, uint64_t start, uint64_t end);\n",
            &[],
            false,
        ),
        (
            "a rename declared for a parameter that was renamed to something else",
            SNAP_PAIR,
            "abi 0.1\ncallback typedef void (*engram_log_callback)(void *user, int32_t level);\nfn int32_t \
             engram_r(uint64_t session, uint64_t from, uint64_t end);\n",
            &[("start", "begin")],
            false,
        ),
    ];
    for (what, old, new, renamed, allowed) in name_cases {
        let renamed: Vec<(String, String)> = renamed.iter().map(|(a, b)| ((*a).to_string(), (*b).to_string())).collect();
        match (parse_snapshot(old), parse_snapshot(new)) {
            (Ok(old), Ok(new)) => {
                let mut wrong = judge(&old, &new, &renamed);
                wrong.extend(renames_unused(&old, &new, &renamed));
                proved.check(wrong.is_empty() == *allowed, || {
                    format!(
                        "{what} must be {}, and the judge said {wrong:?}",
                        if *allowed { "allowed" } else { "refused" }
                    )
                });
            }
            (Err(e), _) | (_, Err(e)) => proved.check(false, || format!("{what}: the canary's snapshot did not parse: {e}")),
        }
    }

    let judged = |new: &str| -> Result<Vec<String>, String> {
        Ok(judge(&parse_snapshot(SNAP_OLD)?, &parse_snapshot(new)?, &[]))
    };
    let cases: &[(&str, &str, bool)] = &[
        ("nothing changed", SNAP_OLD, true),
        (
            "a function removed with no major version",
            "abi 0.2\nconst ENGRAM_X 1\nfn int32_t engram_a(uint64_t session, const uint8_t *text, size_t \
             text_len);\ntype engram_session uint64_t\n",
            false,
        ),
        (
            "a function removed with a major version",
            "abi 1.0\nconst ENGRAM_X 1\nfn int32_t engram_a(uint64_t session, const uint8_t *text, size_t \
             text_len);\ntype engram_session uint64_t\n",
            true,
        ),
        (
            "a function added with a minor version",
            "abi 0.2\nconst ENGRAM_X 1\nfn int32_t engram_a(uint64_t session, const uint8_t *text, size_t \
             text_len);\nfn int32_t engram_b(uint64_t session);\nfn int32_t engram_c(uint64_t session);\ntype \
             engram_session uint64_t\n",
            true,
        ),
        (
            "a function added with no version",
            "abi 0.1\nconst ENGRAM_X 1\nfn int32_t engram_a(uint64_t session, const uint8_t *text, size_t \
             text_len);\nfn int32_t engram_b(uint64_t session);\nfn int32_t engram_c(uint64_t session);\ntype \
             engram_session uint64_t\n",
            false,
        ),
        (
            "a signature changed with no major version",
            "abi 0.2\nconst ENGRAM_X 1\nfn int32_t engram_a(uint64_t session, const uint8_t *text, uint32_t \
             text_len);\nfn int32_t engram_b(uint64_t session);\ntype engram_session uint64_t\n",
            false,
        ),
        (
            "three parameters renamed and nothing declared",
            "abi 0.1\nconst ENGRAM_X 1\nfn int32_t engram_a(uint64_t s, const uint8_t *statement, size_t \
             statement_len);\nfn int32_t engram_b(uint64_t session);\ntype engram_session uint64_t\n",
            false,
        ),
        (
            "a constant's value changed with no major version",
            "abi 0.2\nconst ENGRAM_X 2\nfn int32_t engram_a(uint64_t session, const uint8_t *text, size_t \
             text_len);\nfn int32_t engram_b(uint64_t session);\ntype engram_session uint64_t\n",
            false,
        ),
        (
            "the version going backwards",
            "abi 0.0\nconst ENGRAM_X 1\nfn int32_t engram_a(uint64_t session, const uint8_t *text, size_t \
             text_len);\nfn int32_t engram_b(uint64_t session);\ntype engram_session uint64_t\n",
            false,
        ),
    ];
    for (what, new, allowed) in cases {
        match judged(new) {
            Ok(wrong) => proved.check(wrong.is_empty() == *allowed, || {
                format!(
                    "{what} must be {}, and the judge said {wrong:?}",
                    if *allowed { "allowed" } else { "refused" }
                )
            }),
            Err(e) => proved.check(false, || format!("{what}: the canary's snapshot did not parse: {e}")),
        }
    }

    let old_codes = "# codes\nbusy = 1014\nsyntax = 2001\n";
    let code = |name: &str, number: u32| (name.to_string(), number);
    let code_cases: &[CodeCase] = &[
        ("the same codes", vec![code("busy", 1014), code("syntax", 2001)], true),
        (
            "a code appended",
            vec![code("busy", 1014), code("panicked", 1015), code("syntax", 2001)],
            true,
        ),
        ("a code renumbered", vec![code("busy", 1016), code("syntax", 2001)], false),
        ("a code removed", vec![code("syntax", 2001)], false),
    ];
    for (what, now, allowed) in code_cases {
        let wrong = judge_codes(old_codes, now);
        proved.check(wrong.is_empty() == *allowed, || {
            format!(
                "{what} must be {}, and the judge said {wrong:?}",
                if *allowed { "allowed" } else { "refused" }
            )
        });
    }

    proved.check(
        ascii("a — b … “c”").ok().as_deref() == Some("a - b ... \"c\"\n") && ascii("naïve").is_err(),
        || {
            "the header's ASCII rule must transliterate the punctuation it knows and refuse a letter it does not"
                .to_string()
        },
    );
    proved.check(
        c_literal("i32", "-1").ok().as_deref() == Some("(-1)")
            && c_literal("u32", "0x10").ok().as_deref() == Some("UINT32_C(0x10)")
            && c_literal("u64", "30_000").ok().as_deref() == Some("UINT64_C(30000)")
            && c_literal("u32", "(A << 16) | B").is_err()
            && c_literal("u32", "-1").is_err(),
        || "a constant's value must render as a plain literal, and a computed one must be refused".to_string(),
    );
    proved
}

/// A rename that was declared and that nothing in the change is: a name
/// mistyped, or a flag left over from another bless. Refused, because a
/// declaration that matches nothing has declared nothing.
fn renames_unused(old: &Snapshot, new: &Snapshot, renamed: &[(String, String)]) -> Vec<String> {
    renamed
        .iter()
        .filter(|(from, to)| {
            !old.entries.iter().any(|(key, was)| {
                has_parameters(key)
                    && new.entries.get(key).is_some_and(|now| {
                        parameters(was)
                            .iter()
                            .zip(parameters(now))
                            .any(|(a, b)| name_of(a) == from && name_of(b) == to)
                    })
            })
        })
        .map(|(from, to)| {
            format!(
                "`--renamed {from}={to}` was given, and no parameter was renamed from `{from}` to `{to}`: a \
                 declaration that matches nothing has declared nothing"
            )
        })
        .collect()
}

/// The fewest canaries a run tries: the number there are. A canary deleted
/// is a rule no longer proved on its fixture, and that must show.
const CANARIES: usize = 46;

/// How the gate was asked to run.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct Mode {
    /// Rewrite the checked-in files, if the version rules allow the change.
    bless: bool,
    /// Record a FIRST baseline: write the files without judging the change
    /// against a snapshot. See [`init_refused`] for when that is allowed.
    init: bool,
    /// Parameter renames declared to be only renames: `(old, new)`.
    renamed: Vec<(String, String)>,
    /// What was wrong with the arguments. A flag this gate does not know is
    /// a finding, never ignored: `--blees` must not read as "compare".
    bad_arguments: Vec<String>,
}

impl Mode {
    /// Compare only: what `cargo xtask all` runs.
    pub(crate) fn check() -> Mode {
        Mode::default()
    }

    /// From the arguments after the task's name.
    pub(crate) fn from_args(args: impl Iterator<Item = String>) -> Mode {
        let mut mode = Mode::default();
        let mut args = args.peekable();
        while let Some(arg) = args.next() {
            match arg.as_str() {
                "--bless" => mode.bless = true,
                "--init" => mode.init = true,
                "--renamed" => match args.next().as_deref().and_then(|pair| pair.split_once('=')) {
                    Some((old, new)) if !old.is_empty() && !new.is_empty() && old != new => {
                        mode.renamed.push((old.to_string(), new.to_string()));
                    }
                    _ => mode
                        .bad_arguments
                        .push("`--renamed` takes `old=new`: the parameter's name before and after".to_string()),
                },
                other => mode.bad_arguments.push(format!(
                    "`{other}` is not an argument of this gate: `--bless`, `--init`, `--renamed old=new`"
                )),
            }
        }
        if mode.init && !mode.bless {
            mode.bad_arguments.push("`--init` is a way of blessing: it is given with `--bless`".to_string());
        }
        if !mode.renamed.is_empty() && !mode.bless {
            mode.bad_arguments
                .push("`--renamed` declares a change being blessed: it is given with `--bless`".to_string());
        }
        mode
    }
}

/// Why `--init` is refused, if it is.
///
/// `--init` writes the three files WITHOUT judging the change against the
/// checked-in snapshot. That is what recording a first baseline needs — and
/// it is exactly the thing the version rules exist to prevent, so it is
/// fenced to the one situation it is for: an ABI nobody has been handed
/// yet. Two facts say so, and both must hold. The version is still the
/// first, 0.1: a later one was reached by a judged change, and is changed
/// by one. And the crate's own manifest still says it is not published.
fn init_refused(root: &Path, version: Option<(u32, u32)>) -> Option<String> {
    if version != Some((0, 1)) {
        let (major, minor) = version.unwrap_or((0, 0));
        return Some(format!(
            "`--init` records the FIRST baseline, ABI 0.1, and the source says {major}.{minor}: a version after the \
             first is reached by a change that was judged, and is changed by one"
        ));
    }
    let manifest = fs::read_to_string(root.join(CRATE).join("Cargo.toml")).unwrap_or_default();
    if !manifest.lines().any(|l| l.trim() == "publish = false") {
        return Some(format!(
            "`--init` re-records the baseline of an ABI nobody has been handed, and {CRATE}/Cargo.toml does not \
             say `publish = false`: a published ABI is changed by raising its version, not by re-recording it"
        ));
    }
    None
}

pub(crate) fn gate(root: &Path, mode: &Mode) -> GateResult {
    let bless = mode.bless;
    let mut findings = Vec::new();
    for bad in &mode.bad_arguments {
        findings.push(format!("{bad}. Nothing was compared and nothing was written"));
    }

    // The rules prove themselves first.
    let proved = canaries();
    for f in &proved.failed {
        findings.push(format!("SELF-TEST FAILED: {f}. The gate's verdict on the ABI means nothing"));
    }
    if proved.tried < CANARIES {
        findings.push(format!(
            "SELF-TEST FAILED: only {} canaries ran, and there are at least {CANARIES}: some of the rules were \
             not tried on their fixtures",
            proved.tried
        ));
    }

    let source = parse(root, &mut findings);
    let exported = source.functions().count();
    if exported == 0 {
        findings.push(format!(
            "SCANNED NOTHING: no export was found under {FFI}. Either the C ABI is gone, or this gate has stopped \
             reading it — and those two print identically unless one of them is made an error"
        ));
    }
    if source.codes.len() < 40 {
        findings.push(format!(
            "only {} error code(s) were read from {ERRORS}: the library has more than forty, so the scan is \
             broken",
            source.codes.len()
        ));
    }

    let version = source.version();
    let mut wrote = Vec::new();
    let mut rebaselined = false;
    // Nothing is rendered from a source that did not parse: a header with a
    // function missing would look like a header.
    if findings.is_empty() {
        match (header(&source), snapshot(&source), version) {
            (Ok(header_text), Ok(snapshot_text), Some((major, _))) => {
                let snapshot_rel = format!("{CRATE}/abi/abi-{major}.txt");
                let codes_text = codes_file(&source);
                let now_codes: Vec<(String, u32)> = source.codes.iter().map(|c| (c.name.clone(), c.number)).collect();

                // Judge the change against what is checked in.
                let previous = checked_in_snapshot(root);
                let old_codes = fs::read_to_string(root.join(CODES)).ok();
                if mode.init {
                    // A first baseline: nothing to judge the functions
                    // against — if this is a situation a baseline may be
                    // recorded in at all.
                    findings.extend(init_refused(root, version));
                    rebaselined = findings.is_empty();
                } else {
                    if let Some((rel, text)) = &previous {
                        match (parse_snapshot(text), parse_snapshot(&snapshot_text)) {
                            (Ok(old), Ok(new)) => {
                                findings.extend(judge(&old, &new, &mode.renamed));
                                findings.extend(renames_unused(&old, &new, &mode.renamed));
                            }
                            (Err(e), _) => findings.push(format!("{rel}: {e}")),
                            (_, Err(e)) => findings.push(format!("the rendered snapshot does not parse: {e}")),
                        }
                    }
                    // The version rules are applied AGAINST the snapshot. A
                    // bless with no snapshot to judge against would accept
                    // any change at all — so where the header says an ABI
                    // exists and its record does not, a bless is refused.
                    if bless && root.join(HEADER).is_file() {
                        if previous.is_none() {
                            findings.push(format!(
                                "{CRATE}/abi/ holds no snapshot (abi-<major>.txt) and {HEADER} is checked in: with \
                                 nothing to judge the change against, a bless would accept any change at all. \
                                 Restore the snapshot. (`--init` records a first baseline, where one may be.)"
                            ));
                        }
                        if old_codes.is_none() {
                            findings.push(format!(
                                "{CODES} is missing and {HEADER} is checked in: with no record of the error codes, \
                                 a bless would accept one renumbered or removed. Restore it. (`--init` records a \
                                 first baseline, where one may be.)"
                            ));
                        }
                    }
                }
                // An error code is never renumbered or removed, whatever
                // the version and however the files are being written.
                if let Some(old_codes) = &old_codes {
                    findings.extend(judge_codes(old_codes, &now_codes));
                }

                let files = [
                    (HEADER.to_string(), header_text),
                    (snapshot_rel, snapshot_text),
                    (CODES.to_string(), codes_text),
                ];
                if bless {
                    // A change the rules refuse is not written, whatever
                    // was asked.
                    if findings.is_empty() {
                        for (rel, text) in &files {
                            let path = root.join(rel);
                            if fs::read_to_string(&path).ok().as_deref() == Some(text.as_str()) {
                                continue;
                            }
                            let written = path
                                .parent()
                                .map_or(Ok(()), fs::create_dir_all)
                                .and_then(|()| fs::write(&path, text));
                            match written {
                                Ok(()) => wrote.push(rel.clone()),
                                Err(e) => findings.push(format!("{rel}: could not be written ({e})")),
                            }
                        }
                    }
                } else {
                    for (rel, text) in &files {
                        match fs::read_to_string(root.join(rel)) {
                            Ok(checked_in) if checked_in == *text => {}
                            Ok(checked_in) => findings.push(format!(
                                "{rel} is not what the source renders — {}. Run `cargo xtask capi-abi --bless`, \
                                 and raise the ABI's version if the change needs it",
                                first_difference(&checked_in, text)
                            )),
                            Err(_) => findings.push(format!(
                                "{rel} is not checked in. Run `cargo xtask capi-abi --bless`"
                            )),
                        }
                    }
                }
            }
            (Err(e), _, _) => findings.push(format!("the header could not be rendered: {e}")),
            (_, Err(e), _) => findings.push(format!("the snapshot could not be rendered: {e}")),
            (_, _, None) => findings.push(
                "ENGRAM_ABI_MAJOR and ENGRAM_ABI_MINOR are not both plain u32 constants: the ABI has no version"
                    .into(),
            ),
        }
    }

    let (major, minor) = version.unwrap_or((0, 0));
    GateResult {
        name: "capi-abi",
        passed: findings.is_empty(),
        scanned: format!(
            "ABI {major}.{minor}: {exported} export(s) in {} file(s), {} constant(s), {} error code(s), {} handle \
             type(s); the header, the snapshot and the error codes {}; canaries: {} of {} rule(s) proved on \
             fixtures",
            source.sections.len(),
            source.constants.len(),
            source.codes.len(),
            source.aliases.len(),
            if bless {
                let how = if rebaselined {
                    " — RE-BASELINED with --init: the version rules were NOT applied to this change"
                } else {
                    ""
                };
                if !findings.is_empty() {
                    "were NOT rewritten: the change is refused".to_string()
                } else if wrote.is_empty() {
                    format!("were already as the source renders them{how}")
                } else {
                    format!("were rewritten ({}){how}", wrote.join(", "))
                }
            } else {
                "compared with what is checked in".to_string()
            },
            proved.tried.saturating_sub(proved.failed.len()),
            proved.tried,
        ),
        findings,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_canaries_hold() {
        let proved = canaries();
        assert_eq!(proved.failed, Vec::<String>::new());
        assert_eq!(proved.tried, CANARIES, "CANARIES is the number of canaries there are: keep it so");
    }

    #[test]
    fn a_camel_name_is_its_c_name() {
        assert_eq!(snake("EngramDatabase"), "engram_database");
        assert_eq!(snake("EngramLogCallback"), "engram_log_callback");
        for (rust, c, ..) in CALLBACKS {
            assert_eq!(snake(rust), *c);
        }
    }

    #[test]
    fn a_parameter_is_its_type_and_its_name_and_both_are_read() {
        assert_eq!(without_name("const uint8_t *statement"), "const uint8_t *");
        assert_eq!(without_name("size_t len"), "size_t");
        assert_eq!(without_name("const uint8_t **text_out"), "const uint8_t **");
        assert_eq!(without_name("void"), "void");
        assert_eq!(name_of("const uint8_t *statement"), "statement");
        assert_eq!(name_of("size_t len"), "len");
        assert_eq!(name_of("const uint8_t **text_out"), "text_out");
        assert_eq!(name_of("void"), "");
        assert_eq!(
            types_only("int32_t (uint64_t start, uint64_t end)"),
            types_only("int32_t (uint64_t end, uint64_t start)"),
            "a swap of two parameters of one type is invisible to the types — which is why names are judged"
        );
    }

    #[test]
    fn an_argument_the_gate_does_not_know_is_a_finding_and_not_a_comparison() {
        let args = |list: &[&str]| Mode::from_args(list.iter().map(|a| (*a).to_string()));
        assert_eq!(args(&[]), Mode::check());
        assert!(args(&["--bless"]).bless && args(&["--bless"]).bad_arguments.is_empty());
        let both = args(&["--bless", "--init", "--renamed", "start=from"]);
        assert!(both.bless && both.init && both.bad_arguments.is_empty());
        assert_eq!(both.renamed, [("start".to_string(), "from".to_string())]);
        // A flag mistyped must not read as "compare, and pass".
        for bad in [&["--blees"][..], &["--init"], &["--renamed", "start=from"], &["--bless", "--renamed", "start"], &["--bless", "--renamed", "a=a"]] {
            assert_eq!(args(bad).bad_arguments.len(), 1, "{bad:?}");
        }
    }

    // ── The gate, run on a copy of the tree ──────────────────────────────
    //
    // The rules above are proved on fixtures. These prove the GATE: the real
    // sources are copied to a scratch directory, one thing is broken in the
    // copy, and the gate is run on it — so each test is a change someone
    // could make, and what the gate says to it.

    /// The workspace this crate is in.
    fn workspace() -> std::path::PathBuf {
        Path::new(env!("CARGO_MANIFEST_DIR")).parent().expect("xtask is in the workspace").to_path_buf()
    }

    /// Every file the gate reads or writes.
    fn files_the_gate_uses(root: &Path) -> Vec<String> {
        let mut rels = vec![CONSTS.to_string(), ERRORS.to_string(), HEADER.to_string(), CODES.to_string()];
        rels.push(format!("{CRATE}/Cargo.toml"));
        for dir in [FFI.to_string(), format!("{CRATE}/abi")] {
            for entry in fs::read_dir(root.join(&dir)).expect("a directory of the C ABI").flatten() {
                rels.push(format!("{dir}/{}", entry.file_name().to_string_lossy()));
            }
        }
        rels
    }

    /// A copy of what the gate uses, in a scratch directory of this test's.
    struct Copy(std::path::PathBuf);

    impl Copy {
        fn new(name: &str) -> Copy {
            let root = std::env::temp_dir().join(format!("engram-capi-abi-{name}-{}", std::process::id()));
            let _ = fs::remove_dir_all(&root);
            let from = workspace();
            for rel in files_the_gate_uses(&from) {
                let to = root.join(&rel);
                fs::create_dir_all(to.parent().expect("a parent")).expect("mkdir");
                fs::copy(from.join(&rel), &to).unwrap_or_else(|e| panic!("copying {rel}: {e}"));
            }
            Copy(root)
        }

        fn read(&self, rel: &str) -> String {
            fs::read_to_string(self.0.join(rel)).unwrap_or_else(|e| panic!("{rel}: {e}"))
        }

        /// Replace `old` with `new` in `rel`: it must be there exactly once,
        /// or the test is not breaking what it says it breaks.
        fn change(&self, rel: &str, old: &str, new: &str) {
            let text = self.read(rel);
            assert_eq!(text.matches(old).count(), 1, "`{old}` is in {rel} {} times", text.matches(old).count());
            fs::write(self.0.join(rel), text.replace(old, new)).expect("written");
        }

        /// The ABI's minor version is `minor`, whatever the tree's is.
        fn at_minor(&self, minor: u32) {
            let text = self.read(CONSTS);
            let line = text.lines().find(|l| l.starts_with("pub const ENGRAM_ABI_MINOR: u32 = ")).expect("the ABI's minor version");
            self.change(CONSTS, line, &format!("pub const ENGRAM_ABI_MINOR: u32 = {minor};"));
        }

        /// A tree whose ABI is the first, 0.1, and recorded as it is.
        fn at_the_first_version(name: &str) -> Copy {
            let copy = Copy::new(name);
            copy.at_minor(1);
            let recorded = copy.run(&["--bless", "--init"]);
            assert!(recorded.passed, "{:#?}", recorded.findings);
            assert!(copy.run(&[]).passed);
            copy
        }

        fn remove(&self, rel: &str) {
            fs::remove_file(self.0.join(rel)).unwrap_or_else(|e| panic!("{rel}: {e}"));
        }

        fn run(&self, args: &[&str]) -> GateResult {
            gate(&self.0, &Mode::from_args(args.iter().map(|a| (*a).to_string())))
        }

        /// The gate fails, and one of its findings says `reason`.
        fn refused(&self, args: &[&str], reason: &str) {
            let result = self.run(args);
            assert!(!result.passed, "the gate passed {args:?}; it must refuse because: {reason}");
            assert!(
                result.findings.iter().any(|f| f.contains(reason)),
                "the gate refused {args:?}, but not because `{reason}`: {:#?}",
                result.findings
            );
        }
    }

    impl Drop for Copy {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    const SNAPSHOT: &str = "crates/engram-capi/abi/abi-0.txt";
    const LIBRARY: &str = "crates/engram-capi/src/ffi/exports_library.rs";
    const SESSION: &str = "crates/engram-capi/src/ffi/exports_session.rs";
    const MODULE: &str = "crates/engram-capi/src/ffi/mod.rs";

    #[test]
    fn the_tree_as_it_is_checked_in_passes() {
        let copy = Copy::new("as-it-is");
        let result = copy.run(&[]);
        assert!(result.passed, "{:#?}", result.findings);
        // And a bless of it changes nothing.
        let before = copy.read(HEADER);
        assert!(copy.run(&["--bless"]).passed);
        assert_eq!(copy.read(HEADER), before);
    }

    /// Finding 1: an export in any spelling but the one line is seen.
    #[test]
    fn an_export_written_another_way_is_seen_and_refused() {
        let attribute = "#[unsafe(no_mangle)]\npub unsafe extern \"C\" fn engram_library_version(";

        let copy = Copy::new("trailing-comment");
        copy.change(LIBRARY, attribute, "#[unsafe(no_mangle)] // the version\npub unsafe extern \"C\" fn engram_library_version(");
        copy.refused(&[], "an export written other than as the line `#[unsafe(no_mangle)]`");
        copy.refused(&["--bless"], "an export written other than as the line");

        let copy = Copy::new("export-name");
        copy.change(
            LIBRARY,
            attribute,
            "#[unsafe(export_name = \"engram_library_version\")]\npub unsafe extern \"C\" fn engram_library_version(",
        );
        copy.refused(&[], "an export written other than as the line `#[unsafe(no_mangle)]`");

        // One the header never had: added under another attribute. Without
        // the token scan this is a function the library exports and the
        // header does not declare, and the gate passes.
        let copy = Copy::new("hidden-export");
        let mut text = copy.read(LIBRARY);
        text.push_str(
            "\n/// Not in the header.\n///\n/// # Safety\n///\n/// None.\n#[unsafe(\n    export_name = \
             \"engram_hidden\"\n)]\npub unsafe extern \"C\" fn hidden() -> i32 {\n    0\n}\n",
        );
        fs::write(copy.0.join(LIBRARY), text).expect("written");
        copy.refused(&[], "export attribute(s)");
        copy.refused(&[], "`engram_hidden`");

        // In a file that is not a file of exports.
        let copy = Copy::new("export-elsewhere");
        let mut text = copy.read("crates/engram-capi/src/ffi/marshal.rs");
        text.push_str("\n#[unsafe(export_name = \"engram_from_marshal\")]\npub unsafe extern \"C\" fn sneaked() -> i32 {\n    0\n}\n");
        fs::write(copy.0.join("crates/engram-capi/src/ffi/marshal.rs"), text).expect("written");
        copy.refused(&[], "`engram_from_marshal` is exported from outside the files of exports");
    }

    /// Finding 1: a file of exports that only some builds have.
    #[test]
    fn a_file_of_exports_under_a_condition_is_refused() {
        let copy = Copy::new("file-cfg");
        let text = copy.read(LIBRARY);
        // After the module's own documentation, where an inner attribute goes.
        let at = text.find("\nuse ").expect("the file's first `use`");
        fs::write(copy.0.join(LIBRARY), format!("{}\n#![cfg(feature = \"extra\")]{}", &text[..at], &text[at..]))
            .expect("written");
        copy.refused(&[], "the whole file is under `#![cfg(…)]`");

        let copy = Copy::new("mod-cfg");
        copy.change(MODULE, "mod exports_tools;", "#[cfg(feature = \"extra\")]\nmod exports_tools;");
        copy.refused(&[], "`mod exports_tools;` is under the attribute(s) [\"cfg\"]");

        let copy = Copy::new("mod-path");
        copy.change(MODULE, "mod exports_read;", "#[path = \"exports_read.rs\"]\nmod exports_read;");
        copy.refused(&[], "`mod exports_read;` is under the attribute(s) [\"path\"]");
    }

    /// Finding 2: two parameters of one type, swapped. The types are
    /// unchanged, so nothing but their names can show it.
    #[test]
    fn two_parameters_of_one_type_swapped_cannot_be_blessed() {
        let copy = Copy::new("swap");
        copy.change(
            SESSION,
            "    database: EngramDatabase,\n    realm: u32,\n    namespace: u32,\n",
            "    database: EngramDatabase,\n    namespace: u32,\n    realm: u32,\n",
        );
        let snapshot = copy.read(SNAPSHOT);
        copy.refused(&["--bless"], "its parameters were REORDERED");
        copy.refused(&["--bless", "--renamed", "realm=namespace", "--renamed", "namespace=realm"], "REORDERED");
        assert_eq!(copy.read(SNAPSHOT), snapshot, "a refused bless rewrote the snapshot");

        // A rename, and only a rename: refused undeclared, blessed declared.
        let copy = Copy::new("rename");
        copy.change(
            SESSION,
            "    database: EngramDatabase,\n    realm: u32,\n    namespace: u32,\n",
            "    database: EngramDatabase,\n    realm: u32,\n    graph: u32,\n",
        );
        copy.refused(&["--bless"], "bless with `--renamed namespace=graph`");
        copy.refused(&["--bless", "--renamed", "namespace=grph"], "no parameter was renamed from `namespace` to `grph`");
        let blessed = copy.run(&["--bless", "--renamed", "namespace=graph"]);
        assert!(blessed.passed, "{:#?}", blessed.findings);
        assert!(copy.read(SNAPSHOT).contains("uint32_t graph"));
        assert!(copy.run(&[]).passed);
    }

    /// Finding 5: with no snapshot there is nothing to judge a change
    /// against, and a bless must not take that for permission.
    #[test]
    fn a_bless_with_no_snapshot_to_judge_against_is_refused() {
        let copy = Copy::new("no-snapshot");
        // A change the rules forbid: a function's parameter type.
        copy.change(LIBRARY, "engram_library_counter(which: u32,", "engram_library_counter(which: u64,");
        copy.refused(&["--bless"], "CHANGED");
        // The way round it: delete the record, then bless.
        copy.remove(SNAPSHOT);
        let header = copy.read(HEADER);
        copy.refused(&["--bless"], "holds no snapshot");
        assert_eq!(copy.read(HEADER), header, "a refused bless rewrote the header");
        assert!(!copy.0.join(SNAPSHOT).exists(), "a refused bless wrote a snapshot");

        let copy = Copy::new("no-codes");
        copy.remove(CODES);
        copy.refused(&["--bless"], "error-codes.txt is missing");
        assert!(!copy.0.join(CODES).exists());
    }

    /// `--init` is the one way to write without judging, and it is fenced
    /// to the first version of an ABI its own manifest calls unpublished.
    #[test]
    fn a_baseline_is_recorded_only_for_the_first_version_of_an_unpublished_abi() {
        // What it is for: an addition to an ABI nobody has been handed.
        let copy = Copy::at_the_first_version("init");
        let mut text = copy.read(LIBRARY);
        text.push_str(
            "\n/// One more.\n///\n/// # Safety\n///\n/// None.\n#[unsafe(no_mangle)]\npub unsafe extern \"C\" fn \
             engram_one_more() -> i32 {\n    guard::status(0, || Ok(()))\n}\n",
        );
        fs::write(copy.0.join(LIBRARY), text).expect("written");
        copy.refused(&["--bless"], "function engram_one_more was ADDED");
        let recorded = copy.run(&["--bless", "--init"]);
        assert!(recorded.passed, "{:#?}", recorded.findings);
        assert!(recorded.scanned.contains("RE-BASELINED"), "{}", recorded.scanned);
        assert!(copy.read(SNAPSHOT).contains("engram_one_more"));
        assert!(copy.run(&[]).passed);

        // Not once the manifest stops saying the crate is unpublished.
        let copy = Copy::at_the_first_version("init-published");
        copy.change("crates/engram-capi/Cargo.toml", "publish = false", "publish = true");
        copy.refused(&["--bless", "--init"], "does not say `publish = false`");

        // Not for a version after the first.
        let copy = Copy::at_the_first_version("init-later");
        copy.at_minor(2);
        copy.refused(&["--bless", "--init"], "`--init` records the FIRST baseline, ABI 0.1");

        // And never for an error code: renumbering one is refused however
        // the files are being written.
        let copy = Copy::at_the_first_version("init-code");
        copy.change(ERRORS, "Busy = 1014,", "Busy = 1019,");
        copy.refused(&["--bless", "--init"], "the error code `busy` was RENUMBERED");
    }
}
