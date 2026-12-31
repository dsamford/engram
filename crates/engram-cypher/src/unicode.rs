//! The four Unicode normal forms: `normalize()`, `IS NORMALIZED` and what `apoc.text.clean` begins with.
//!
//! By the tables of the `unicode-normalization` crate, of Unicode [`UNICODE_VERSION`]. A character that version does
//! not know is itself in every form, and may be another thing by a later one.
//!
//! What a call may hold is charged before it holds it ([`builds`]). A stop is looked at as the text is read, inside a
//! run of marks too: the crate gathers a run whole, to put its marks in order, and one may be as long as its text.

use std::cell::Cell;

use unicode_normalization::{IsNormalized, UnicodeNormalization, is_nfc_quick, is_nfd_quick, is_nfkc_quick, is_nfkd_quick};

use crate::eval::EvalError;

/// The version of the tables: what they say may differ by another.
#[cfg(test)]
pub(crate) use unicode_normalization::UNICODE_VERSION;

/// The internal function `x IS [NOT] [form] NORMALIZED` is left as.
pub(crate) const NORMALIZED_TEST: &str = "__is_normalized";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Form {
    Nfc,
    Nfd,
    Nfkc,
    Nfkd,
}

impl Form {
    /// The form a word names, in any case.
    pub(crate) fn of(word: &str) -> Option<Form> {
        [("NFC", Form::Nfc), ("NFD", Form::Nfd), ("NFKC", Form::Nfkc), ("NFKD", Form::Nfkd)]
            .into_iter()
            .find(|(w, _)| w.eq_ignore_ascii_case(word))
            .map(|(_, f)| f)
    }

    fn quick(self, s: &str) -> IsNormalized {
        match self {
            Form::Nfc => is_nfc_quick(s.chars()),
            Form::Nfd => is_nfd_quick(s.chars()),
            Form::Nfkc => is_nfkc_quick(s.chars()),
            Form::Nfkd => is_nfkd_quick(s.chars()),
        }
    }
}

/// The bytes a text of `len` bytes may take as it is brought into `form`, at the most. The text it becomes: three
/// bytes for one, or eleven where the form takes compatible characters for one another. And its marks while they are
/// put in order: eight bytes for each of two of text, twice over as the buffer they stand in grows.
pub(crate) fn builds(form: Form, len: usize) -> usize {
    match form {
        Form::Nfc | Form::Nfd => len.saturating_mul(3 + 16),
        Form::Nfkc | Form::Nfkd => len.saturating_mul(11 + 16),
    }
}

/// The characters of a text, until its statement is stopped: it ends there, and `stopped` says so.
struct Heard<'t> {
    chars: std::str::Chars<'t>,
    seen: usize,
    stopped: &'t Cell<bool>,
}

impl Iterator for Heard<'_> {
    type Item = char;

    fn next(&mut self) -> Option<char> {
        if self.seen.is_multiple_of(1024) && crate::cancel::cancel_requested() {
            self.stopped.set(true);
        }
        self.seen += 1;
        if self.stopped.get() { None } else { self.chars.next() }
    }
}

/// `s` in `form`.
pub(crate) fn normalized(form: Form, s: &str) -> Result<String, EvalError> {
    if form.quick(s) == IsNormalized::Yes {
        return Ok(s.to_string());
    }
    let stopped = Cell::new(false);
    let chars = Heard { chars: s.chars(), seen: 0, stopped: &stopped };
    let out: String = match form {
        Form::Nfc => chars.nfc().collect(),
        Form::Nfd => chars.nfd().collect(),
        Form::Nfkc => chars.nfkc().collect(),
        Form::Nfkd => chars.nfkd().collect(),
    };
    if stopped.get() { Err(EvalError::Cancelled) } else { Ok(out) }
}

/// Whether `s` is in `form`.
pub(crate) fn is_normalized(form: Form, s: &str) -> Result<bool, EvalError> {
    match form.quick(s) {
        IsNormalized::Yes => Ok(true),
        IsNormalized::No => Ok(false),
        IsNormalized::Maybe => Ok(normalized(form, s)? == s),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const FORMS: [Form; 4] = [Form::Nfc, Form::Nfd, Form::Nfkc, Form::Nfkd];

    fn text(points: &str) -> String {
        points.split(' ').map(|p| char::from_u32(u32::from_str_radix(p, 16).expect("a number")).expect("a character")).collect()
    }

    fn of(form: Form, s: &str) -> String {
        let out = normalized(form, s).expect("nothing stops it");
        assert_eq!(is_normalized(form, s).expect("nothing stops it"), out == s, "{form:?} of {s:?}");
        assert!(out.len() <= builds(form, s.len()), "{form:?} of {s:?} is more than was reckoned");
        out
    }

    /// UNICODE'S OWN TEST, whole, for the version the page names. Another version of the tables fails here before it
    /// can answer a query otherwise.
    #[test]
    fn the_forms_are_unicodes_own() {
        assert_eq!(UNICODE_VERSION, (17, 0, 0), "the page on functions names the version: change both, and the file");
        let file = include_str!("../tests/data/normalization-17.0.0.txt");
        let (mut lines, mut part, mut single) = (0, 0, std::collections::BTreeSet::new());
        for line in file.lines().filter(|l| !l.starts_with('#')) {
            if let Some(p) = line.strip_prefix('@') {
                part = p.parse().expect("a part");
                continue;
            }
            let c: Vec<String> = line.split(';').map(text).collect();
            let [source, nfc, nfd, nfkc, nfkd] = c.as_slice() else { panic!("`{line}`") };
            for s in [source, nfc, nfd] {
                assert_eq!((&of(Form::Nfc, s), &of(Form::Nfd, s)), (nfc, nfd), "`{line}`");
            }
            for s in [nfkc, nfkd] {
                assert_eq!((&of(Form::Nfc, s), &of(Form::Nfd, s)), (nfkc, nfkd), "`{line}`");
            }
            for s in &c {
                assert_eq!((&of(Form::Nfkc, s), &of(Form::Nfkd, s)), (nfkc, nfkd), "`{line}`");
            }
            if part == 1 {
                single.extend(source.chars());
            }
            lines += 1;
        }
        assert_eq!((lines, single.len()), (8_862, LISTED), "the file is not whole");
        // A Hangul syllable is made of two or three letters.
        for i in 0..11_172u32 {
            let at = |base: u32, n: u32| char::from_u32(base + n).expect("a letter");
            let apart: String =
                [at(0x1100, i / 588), at(0x1161, i % 588 / 28)].into_iter().chain((i % 28 > 0).then(|| at(0x11A7, i % 28))).collect();
            let whole = at(0xAC00, i).to_string();
            assert_eq!((of(Form::Nfc, &apart), of(Form::Nfkc, &apart)), (whole.clone(), whole.clone()));
            assert_eq!((of(Form::Nfd, &whole), of(Form::Nfkd, &whole)), (apart.clone(), apart));
        }
        // And every other character is itself.
        for c in ('\0'..=char::MAX).filter(|c| !single.contains(c) && !('\u{AC00}'..='\u{D7A3}').contains(c)) {
            let mut bytes = [0; 4];
            let s: &str = c.encode_utf8(&mut bytes);
            assert!(FORMS.iter().all(|f| f.quick(s) != IsNormalized::No && of(*f, s) == s), "{c:?}");
        }
    }

    /// How many single characters the file lists.
    const LISTED: usize = 5_914;

    /// A stop is heard inside a run of marks, which has no end of its own.
    #[test]
    fn a_stop_ends_a_run_of_marks() {
        let marks = "a".to_string() + &"\u{301}\u{316}".repeat(5_000);
        assert!(normalized(Form::Nfc, &marks).is_ok());
        let flag = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(true));
        let stopped = crate::cancel::with_cancel(Some(flag), || normalized(Form::Nfc, &marks));
        assert_eq!(stopped, Err(EvalError::Cancelled));
    }
}
