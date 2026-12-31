//! A text cut into the words of a model.
//!
//! First the words the list adds are found, the longest at each place; what is
//! between them is split where the model's rule splits it; each piece then
//! begins as its single bytes, those the list has no word for left out, and of
//! all neighbours the pair that comes first
//! in the list is made one word, again and again, until no pair is left.

use std::cmp::Reverse;
use std::collections::BinaryHeap;

use regex_syntax::hir::{Class, HirKind};
use unicode_normalization::UnicodeNormalization;

use crate::words::{Rules, Words};
use crate::{Unusable, unusable};

/// The rule by which a text is split before its words are made.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Splitting {
    /// Runs of letters, of digits and of anything else, each with the space
    /// before it: `'s|'t|'re|'ve|'m|'ll|'d| ?\p{L}+| ?\p{N}+| ?[^\s\p{L}\p{N}]+|\s+(?!\S)|\s+`.
    Runs,
    /// Words parted where a small letter is followed by a capital one, digits
    /// by threes, the ends of lines by themselves.
    Cases,
}

/// The numbers of a text's words, or how many there would be.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Tokens {
    /// Every word, between the marks of beginning and end.
    All(Vec<u32>),
    /// More than was allowed.
    TooMany,
}

/// Characters, as ranges in ascending order.
struct Set(Vec<(char, char)>);

impl Set {
    fn of(class: &str) -> Result<Set, Unusable> {
        let hir = regex_syntax::parse(class).map_err(|e| Unusable(format!("the class {class}: {e}")))?;
        match hir.kind() {
            HirKind::Class(Class::Unicode(c)) => Ok(Set(c.ranges().iter().map(|r| (r.start(), r.end())).collect())),
            _ => unusable!("{class} is no class of characters"),
        }
    }

    fn has(&self, c: char) -> bool {
        self.0
            .binary_search_by(|(from, to)| {
                if c < *from {
                    std::cmp::Ordering::Greater
                } else if c > *to {
                    std::cmp::Ordering::Less
                } else {
                    std::cmp::Ordering::Equal
                }
            })
            .is_ok()
    }
}

/// Cuts texts into words.
pub struct Tokenizer {
    words: Words,
    rules: Rules,
    letters: Set,
    digits: Set,
    /// What a word of [`Splitting::Cases`] may begin with, and what it ends
    /// with: capitals, small letters, and in both what is neither.
    begins: Set,
    ends: Set,
    /// What a word that stands alone may not have beside it.
    of_words: Set,
}

fn newline(c: char) -> bool {
    c == '\n' || c == '\r'
}

impl Tokenizer {
    /// Of the word list in the file `bytes`, of a model whose table has `numbers`
    /// rows.
    pub fn of(bytes: &[u8], numbers: usize) -> Result<Tokenizer, Unusable> {
        let (words, rules) = Words::of(bytes, numbers)?;
        Ok(Tokenizer {
            words,
            rules,
            letters: Set::of(r"\p{L}")?,
            digits: Set::of(r"\p{N}")?,
            begins: Set::of(r"[\p{Lu}\p{Lt}\p{Lm}\p{Lo}\p{M}]")?,
            ends: Set::of(r"[\p{Ll}\p{Lm}\p{Lo}\p{M}]")?,
            of_words: Set::of(r"\w")?,
        })
    }

    /// What the word list takes in memory, in bytes.
    #[must_use]
    pub fn held(&self) -> usize {
        self.words.held()
    }

    /// The words of `text` between its two marks, if they are `most` at the
    /// most, the marks counted.
    #[must_use]
    pub fn cut(&self, text: &str, most: usize) -> Tokens {
        let Some(most) = most.checked_sub(1) else {
            return Tokens::TooMany;
        };
        let composed: String;
        let text = if self.rules.composed {
            composed = text.nfc().collect();
            composed.as_str()
        } else {
            text
        };
        let mut out = vec![self.rules.begin];
        let (mut from, mut at) = (0, 0);
        while at < text.len() {
            let rest = &text[at..];
            if let Some(word) = self.words.added().iter().find(|w| rest.starts_with(w.text.as_str())) {
                let end = at + word.text.len();
                let beside = |c: Option<char>| word.alone && c.is_some_and(|c| self.of_words.has(c));
                // One that has to stand alone and does not is text, all of it.
                if !beside(text[..at].chars().next_back()) && !beside(text[end..].chars().next()) {
                    self.split(&text[from..at], &mut out, most);
                    out.push(word.id);
                    from = end;
                }
                at = end;
            } else {
                at += rest.chars().next().map_or(1, char::len_utf8);
            }
            if out.len() > most {
                return Tokens::TooMany;
            }
        }
        self.split(&text[from..], &mut out, most);
        if out.len() > most {
            return Tokens::TooMany;
        }
        out.push(self.rules.end);
        Tokens::All(out)
    }

    /// The words of `text`, in which no added word stands. It may stop past
    /// `most` words.
    fn split(&self, text: &str, out: &mut Vec<u32>, most: usize) {
        for piece in self.pieces(text) {
            if out.len() > most {
                return;
            }
            self.piece(piece.as_bytes(), out);
        }
    }

    /// Where the word list's rule splits `text`.
    pub fn pieces<'t>(&self, text: &'t str) -> impl Iterator<Item = &'t str> {
        let chars: Vec<(usize, char)> = text.char_indices().collect();
        let mut at = 0;
        std::iter::from_fn(move || {
            let from = chars.get(at)?.0;
            at = match self.rules.splitting {
                Splitting::Runs => self.run(&chars, at),
                Splitting::Cases => self.case(&chars, at),
            };
            Some(&text[from..chars.get(at).map_or(text.len(), |c| c.0)])
        })
    }

    /// Where the run of characters `is` holds of ends, from `at` on.
    fn while_in(chars: &[(usize, char)], at: usize, is: impl Fn(char) -> bool) -> usize {
        at + chars[at.min(chars.len())..].iter().take_while(|(_, c)| is(*c)).count()
    }

    /// The end of a run of white space at `at`: all of it where the text ends
    /// with it, else all but the last, which goes with what follows.
    fn blank(chars: &[(usize, char)], at: usize) -> usize {
        let end = Self::while_in(chars, at, char::is_whitespace);
        if end < chars.len() && end - at > 1 { end - 1 } else { end }
    }

    /// The end of the shortened word at `at` (`'s`, `'t`, `'re`, `'ve`, `'m`,
    /// `'ll`, `'d`), or `at`. `any_case`: capitals too, and the long s.
    fn shortened(chars: &[(usize, char)], at: usize, any_case: bool) -> usize {
        let small = |i: usize| match chars.get(i) {
            Some((_, 'ſ')) if any_case => Some('s'),
            Some((_, c)) if any_case => Some(c.to_ascii_lowercase()),
            Some((_, c)) => Some(*c),
            None => None,
        };
        if small(at) != Some('\'') {
            return at;
        }
        match (small(at + 1), small(at + 2)) {
            (Some('s' | 't' | 'm' | 'd'), _) => at + 2,
            (Some('r' | 'v'), Some('e')) | (Some('l'), Some('l')) => at + 3,
            _ => at,
        }
    }

    /// [`Splitting::Runs`]: the end of the piece that begins at `at`.
    fn run(&self, chars: &[(usize, char)], at: usize) -> usize {
        let end = Self::shortened(chars, at, false);
        if end > at {
            return end;
        }
        // A space goes with what follows it.
        let first = at + usize::from(chars[at].1 == ' ' && chars.get(at + 1).is_some_and(|(_, c)| !c.is_whitespace()));
        let c = chars[first].1;
        if self.letters.has(c) {
            Self::while_in(chars, first, |c| self.letters.has(c))
        } else if self.digits.has(c) {
            Self::while_in(chars, first, |c| self.digits.has(c))
        } else if !c.is_whitespace() {
            Self::while_in(chars, first, |c| !c.is_whitespace() && !self.letters.has(c) && !self.digits.has(c))
        } else {
            Self::blank(chars, at)
        }
    }

    /// [`Splitting::Cases`]: the end of the piece that begins at `at`.
    fn case(&self, chars: &[(usize, char)], at: usize) -> usize {
        let c = chars[at].1;
        // One character that is no letter, digit or end of a line may go before
        // a word; where no word follows it, it is not taken for that.
        let before = !newline(c) && !self.letters.has(c) && !self.digits.has(c);
        let starts = [at + 1, at];
        let starts = if before { &starts[..] } else { &starts[1..] };
        for lower in [true, false] {
            for from in starts {
                if let Some(end) = if lower { self.ends_low(chars, *from) } else { self.begins_high(chars, *from) } {
                    return Self::shortened(chars, end, true);
                }
            }
        }
        if self.digits.has(c) {
            return Self::while_in(&chars[..chars.len().min(at + 3)], at, |c| self.digits.has(c));
        }
        let first = at + usize::from(c == ' ');
        let other = |c: char| !c.is_whitespace() && !self.letters.has(c) && !self.digits.has(c);
        let end = Self::while_in(chars, first, other);
        if end > first {
            return Self::while_in(chars, end, |c| newline(c) || c == '/');
        }
        // White space: up to its last end of a line, or as a run.
        let end = Self::while_in(chars, at, char::is_whitespace);
        match chars[at..end].iter().rposition(|(_, c)| newline(*c)) {
            Some(last) => at + last + 1,
            None => Self::blank(chars, at),
        }
    }

    /// Characters a word may begin with, as many as there are, then at least one
    /// it may end with, as many as there are; what is both may be given back.
    fn ends_low(&self, chars: &[(usize, char)], from: usize) -> Option<usize> {
        let high = Self::while_in(chars, from, |c| self.begins.has(c));
        let low = Self::while_in(chars, high, |c| self.ends.has(c));
        if low > high {
            return Some(low);
        }
        let last = chars[from..high].iter().rposition(|(_, c)| self.ends.has(*c))?;
        Some(from + last + 1)
    }

    /// At least one character a word may begin with, then any it may end with.
    fn begins_high(&self, chars: &[(usize, char)], from: usize) -> Option<usize> {
        let high = Self::while_in(chars, from, |c| self.begins.has(c));
        (high > from).then(|| Self::while_in(chars, high, |c| self.ends.has(c)))
    }

    /// The words of one piece.
    fn piece(&self, bytes: &[u8], out: &mut Vec<u32>) {
        if let Some(id) = self.words.number(bytes).filter(|_| self.rules.whole_first) {
            out.push(id);
            return;
        }
        // A chain of words, each with its neighbours' places; a word that was
        // made part of the one before it has no number any more.
        struct Link {
            id: Option<u32>,
            before: usize,
            after: usize,
        }
        const NONE: usize = usize::MAX;
        let ids: Vec<u32> = bytes.iter().filter_map(|b| self.words.byte(*b)).collect();
        let n = ids.len();
        let mut chain: Vec<Link> = (0..n)
            .map(|i| Link {
                id: Some(ids[i]),
                before: i.wrapping_sub(1),
                after: if i + 1 < n { i + 1 } else { NONE },
            })
            .collect();
        // What could be made: the earliest in the list first, of equals the
        // leftmost. An entry that no longer holds is passed over.
        let mut waiting = BinaryHeap::new();
        let ask = |chain: &[Link], at: usize| {
            let (a, next) = (chain[at].id?, chain[at].after);
            let b = chain.get(next)?.id?;
            self.words.made(a, b).map(|(rank, made)| Reverse((rank, at, a, b, made)))
        };
        waiting.extend((0..n).filter_map(|i| ask(&chain, i)));
        while let Some(Reverse((_, at, a, b, made))) = waiting.pop() {
            let next = chain[at].after;
            if chain[at].id != Some(a) || chain.get(next).and_then(|l| l.id) != Some(b) {
                continue;
            }
            chain[at].id = Some(made);
            chain[next].id = None;
            let after = chain[next].after;
            chain[at].after = after;
            if let Some(l) = chain.get_mut(after) {
                l.before = at;
            }
            waiting.extend(ask(&chain, at));
            if let Some(more) = chain.get(chain[at].before).and_then(|_| ask(&chain, chain[at].before)) {
                waiting.push(more);
            }
        }
        out.extend(chain.iter().filter_map(|l| l.id));
    }
}
