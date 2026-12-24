//! A client's text, as a log line may carry it (remediation gate G9).
//!
//! What a client sends is its own to choose, byte for byte: a principal's
//! name, a token's subject, a driver's user agent, a name in a statement. A
//! control character in it is a forged log line: a `\r` rewrites the line an
//! operator's terminal shows, a line feed starts a line the server never
//! wrote, an escape sequence recolours or clears it, and a right-to-left
//! override reorders what the operator reads. So such text reaches a line
//! only through [`escape_for_log`], and a value held as a [`ClientText`] has
//! no other rendering: it has no `Display`, its `Debug` is escaped, and
//! [`ClientText::as_raw`], the one way to its characters, is for what is not
//! a line — a comparison, a lookup.
//!
//! `cargo xtask hygiene` holds the type to that: a print or format macro
//! that formats a `ClientText` other than through [`ClientText::escaped`], or
//! its raw text other than through [`escape_for_log`], is refused.
//!
//! The escape lives here, in the crate every other one depends on, so the
//! parser, the wire, the engine, the server and the audit trail share it.

use std::fmt;

/// `text` made safe to write into a log line. Every control character — C0
/// (`\r`, `\t`, ESC …), DEL and C1 — and every character that reorders or
/// breaks a line as it is displayed (the bidirectional controls, the line and
/// paragraph separators) is written as an escape, and so is the backslash, so
/// an escape in the output always stands for the character and never for a
/// backslash the text carried. Everything else is kept.
pub fn escape_for_log(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    // Writing to a `String` cannot fail.
    let _ = write_escaped(text, &mut out);
    out
}

/// Whether [`escape_for_log`] writes `c` as an escape: a control character,
/// or one that reorders or breaks a line as it is displayed. The backslash,
/// which it escapes so an escape is never ambiguous, is not one.
pub fn is_log_control(c: char) -> bool {
    c.is_control() || reorders_a_line(c)
}

/// The characters that are not controls but change how a line displays: the
/// bidirectional marks, embeddings, overrides and isolates, and the Unicode
/// line and paragraph separators.
fn reorders_a_line(c: char) -> bool {
    matches!(
        c,
        '\u{061c}' | '\u{200e}' | '\u{200f}' | '\u{2028}' | '\u{2029}' | '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}'
    )
}

/// [`escape_for_log`]'s escape, written to `out` as it goes.
fn write_escaped(text: &str, out: &mut impl fmt::Write) -> fmt::Result {
    for c in text.chars() {
        match c {
            '\\' => out.write_str("\\\\")?,
            '\n' => out.write_str("\\n")?,
            '\r' => out.write_str("\\r")?,
            '\t' => out.write_str("\\t")?,
            c if is_log_control(c) => write!(out, "\\u{{{:x}}}", u32::from(c))?,
            c => out.write_char(c)?,
        }
    }
    Ok(())
}

/// Text a client sent, held so it can reach a line only escaped.
///
/// It has no `Display`, so it cannot be formatted as it came:
///
/// ```compile_fail,E0277
/// let t = engram_observe::ClientText::new("t\r\u{1b}[2Kforged");
/// let line = format!("{t}");
/// ```
///
/// ```compile_fail,E0599
/// let t = engram_observe::ClientText::new("t\r\u{1b}[2Kforged");
/// let line = t.to_string();
/// ```
///
/// [`ClientText::escaped`] is how a line carries it, and its `Debug` is the
/// same escape:
///
/// ```
/// let t = engram_observe::ClientText::new("t\r\u{1b}[2Kforged");
/// assert_eq!(format!("agent {}", t.escaped()), "agent t\\r\\u{1b}[2Kforged");
/// assert_eq!(format!("{t:?}"), "ClientText(\"t\\r\\u{1b}[2Kforged\")");
/// ```
#[derive(Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct ClientText(String);

impl ClientText {
    /// Hold `text`, which a client sent.
    pub fn new(text: impl Into<String>) -> ClientText {
        ClientText(text.into())
    }

    /// The text as a line may carry it: [`escape_for_log`]'s escape, written
    /// as it is formatted.
    pub fn escaped(&self) -> impl fmt::Display + '_ {
        Escaped(&self.0)
    }

    /// The text as the client sent it, for what is not a line: a comparison,
    /// a lookup, a key. A print or format macro that formats it is refused by
    /// `cargo xtask hygiene`, unless it is [`escape_for_log`]'s argument.
    pub fn as_raw(&self) -> &str {
        &self.0
    }
}

impl From<&str> for ClientText {
    fn from(text: &str) -> ClientText {
        ClientText::new(text)
    }
}

impl From<String> for ClientText {
    fn from(text: String) -> ClientText {
        ClientText(text)
    }
}

impl fmt::Debug for ClientText {
    /// Escaped, as [`ClientText::escaped`] writes it: a `Debug` of a value
    /// that holds one is a line too.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "ClientText(\"{}\")", self.escaped())
    }
}

/// [`ClientText::escaped`]'s rendering.
struct Escaped<'a>(&'a str);

impl fmt::Display for Escaped<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write_escaped(self.0, f)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::marker::PhantomData;

    /// A carriage return, a line feed and the escape sequence that clears a
    /// terminal line: what a client puts in a name to forge the line after.
    const FORGED: &str = "t\r\n\u{1b}[2Kforged";

    /// Whether `T` has a `Display`, as method resolution decides it: the
    /// probe's own `displays` is found first when `T: Display`, and the one
    /// on a reference to it only when not.
    struct Probe<T>(PhantomData<T>);
    trait Displays {
        fn displays(&self) -> bool {
            true
        }
    }
    impl<T: fmt::Display> Displays for Probe<T> {}
    trait DoesNotDisplay {
        fn displays(&self) -> bool {
            false
        }
    }
    impl<T> DoesNotDisplay for &Probe<T> {}

    // Both probes are called through a borrow, which is what makes the
    // fallback on `&Probe<T>` reachable: for a type with a `Display` the
    // borrow is one the compiler would make itself.
    #[allow(clippy::needless_borrow)]
    #[test]
    fn a_client_string_has_no_display_and_prints_only_escaped() {
        assert!((&Probe::<String>(PhantomData)).displays(), "the probe finds a Display where there is one");
        assert!(!(&Probe::<ClientText>(PhantomData)).displays(), "a ClientText has no Display");
        let t = ClientText::new(FORGED);
        assert_eq!(t.escaped().to_string(), "t\\r\\n\\u{1b}[2Kforged");
        assert_eq!(format!("{t:?}"), "ClientText(\"t\\r\\n\\u{1b}[2Kforged\")");
        assert_eq!(t.as_raw(), FORGED, "the text itself is there for what is not a line");
        assert_eq!(escape_for_log(FORGED), t.escaped().to_string(), "one escape, whichever way it is reached");
        // A C1 control, DEL, a right-to-left override and an isolate, which
        // reorder what an operator reads, and a backslash, so no escape in
        // the output is ambiguous.
        let reordered = ClientText::from("a\u{85}\u{7f}\u{202e}\u{2066}b\\c");
        assert_eq!(reordered.escaped().to_string(), "a\\u{85}\\u{7f}\\u{202e}\\u{2066}b\\\\c");
        for line in [t.escaped().to_string(), format!("{t:?}"), reordered.escaped().to_string()] {
            assert!(!line.chars().any(is_log_control), "{line:?}");
        }
        assert!("\u{1b}\u{85}\u{2028}".chars().all(is_log_control));
        assert!(!"plain words, ascii and ünïcode".chars().any(is_log_control));
    }
}
