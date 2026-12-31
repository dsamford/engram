//! The word list: every word the model knows, by its bytes, and the pairs of
//! words that are made one.
//!
//! It comes out of the model's `tokenizer.json`, straight into the types below:
//! no tree of everything the file says is ever built, a word is at most
//! [`MOST_WORD_BYTES`] long, each number stands once, and a pair is taken only
//! where both its halves and what they make are words.

use std::collections::BTreeMap;

use serde::Deserialize;

use crate::bounded::{Few, Table};
use crate::config::MOST_WORDS;
use crate::file::shown;
use crate::tokenizer::Splitting;
use crate::{Unusable, unusable};

/// The longest word a list may hold, in bytes as the file writes them.
pub const MOST_WORD_BYTES: usize = 1024;

/// The most pairs a list may hold.
const MOST_PAIRS: usize = 1 << 21;
/// The most words it may add: each is looked for at every place of a text.
const MOST_ADDED: usize = 4096;

/// The file.
#[derive(Deserialize)]
struct File {
    normalizer: Option<Kind>,
    pre_tokenizer: Option<Before>,
    post_processor: Option<Marks>,
    #[serde(default)]
    added_tokens: Few<Added, MOST_ADDED>,
    model: Listed,
}

#[derive(Deserialize)]
struct Kind {
    #[serde(rename = "type")]
    kind: String,
}

/// How a text is split before its words are made.
#[derive(Deserialize)]
struct Before {
    #[serde(rename = "type")]
    kind: String,
    #[serde(default)]
    add_prefix_space: bool,
    #[serde(default)]
    use_regex: bool,
    #[serde(default)]
    pretokenizers: Few<Before, 16>,
    pattern: Option<Pattern>,
    #[serde(default)]
    behavior: String,
    #[serde(default)]
    invert: bool,
}

#[derive(Deserialize)]
struct Pattern {
    #[serde(rename = "Regex")]
    regex: Option<String>,
}

/// What is set around a text.
#[derive(Deserialize)]
struct Marks {
    #[serde(rename = "type")]
    kind: String,
    #[serde(default)]
    single: Few<Around, 16>,
    #[serde(default)]
    special_tokens: Table<Mark, MOST_ADDED>,
}

#[derive(Deserialize)]
enum Around {
    SpecialToken { id: String },
    Sequence {},
}

#[derive(Deserialize)]
struct Mark {
    ids: Vec<u32>,
}

/// The one split by a pattern there is a rule for, [`Splitting::Cases`].
const CASES: &str = r"[^\r\n\p{L}\p{N}]?[\p{Lu}\p{Lt}\p{Lm}\p{Lo}\p{M}]*[\p{Ll}\p{Lm}\p{Lo}\p{M}]+(?i:'s|'t|'re|'ve|'m|'ll|'d)?|[^\r\n\p{L}\p{N}]?[\p{Lu}\p{Lt}\p{Lm}\p{Lo}\p{M}]+[\p{Ll}\p{Lm}\p{Lo}\p{M}]*(?i:'s|'t|'re|'ve|'m|'ll|'d)?|\p{N}{1,3}| ?[^\s\p{L}\p{N}]+[\r\n/]*|\s*[\r\n]+|\s+(?!\S)|\s+";

/// What the file says of a text before and after its words are made.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Rules {
    /// How it is split.
    pub splitting: Splitting,
    /// Whether it is brought to its composed normal form before.
    pub composed: bool,
    /// Whether a piece that is a word is taken whole, before its bytes are
    /// looked at.
    pub whole_first: bool,
    /// The mark it begins with.
    pub begin: u32,
    /// The mark it ends with.
    pub end: u32,
}

impl File {
    fn rules(&self) -> Result<Rules, Unusable> {
        let bytes = |b: &Before, regex: bool| b.kind == "ByteLevel" && b.use_regex == regex && !b.add_prefix_space;
        let splitting = match &self.pre_tokenizer {
            Some(b) if bytes(b, true) => Splitting::Runs,
            Some(b) if b.kind == "Sequence" => match b.pretokenizers.0.as_slice() {
                [split, last]
                    if split.kind == "Split"
                        && split.behavior == "Isolated"
                        && !split.invert
                        && split.pattern.as_ref().and_then(|p| p.regex.as_deref()) == Some(CASES)
                        && bytes(last, false) =>
                {
                    Splitting::Cases
                }
                _ => return unusable!("the word list splits a text by a rule that is not known here"),
            },
            _ => return unusable!("the word list splits a text by a rule that is not known here"),
        };
        let composed = match self.normalizer.as_ref().map(|n| n.kind.as_str()) {
            None => false,
            Some("NFC") => true,
            Some(other) => return unusable!("the word list changes a text by `{}` first, which is not done here", shown(other)),
        };
        let marks = self.post_processor.as_ref().filter(|p| p.kind == "TemplateProcessing");
        let mark = |name: &String| marks.and_then(|p| p.special_tokens.0.get(name)).map(|m| m.ids.as_slice());
        let (begin, end) = match marks.map(|p| p.single.0.as_slice()) {
            Some([Around::SpecialToken { id: a }, Around::Sequence {}, Around::SpecialToken { id: b }]) => match (mark(a), mark(b)) {
                (Some([a]), Some([b])) => (*a, *b),
                _ => return unusable!("the marks around a text are not among those the word list names"),
            },
            _ => return unusable!("the word list does not set one mark before a text and one after it"),
        };
        Ok(Rules {
            splitting,
            composed,
            whole_first: self.model.ignore_merges,
            begin,
            end,
        })
    }
}

#[derive(Deserialize)]
struct Added {
    id: u32,
    content: String,
    special: bool,
    /// Whether it takes the blanks before it along, those after it, or stands
    /// only where no character of a word is beside it.
    #[serde(default)]
    lstrip: bool,
    #[serde(default)]
    rstrip: bool,
    #[serde(default)]
    single_word: bool,
}

#[derive(Deserialize)]
struct Listed {
    #[serde(rename = "type")]
    kind: String,
    #[serde(default)]
    ignore_merges: bool,
    /// What stands for a byte that has no word, where something does.
    unk_token: Option<String>,
    #[serde(default)]
    byte_fallback: bool,
    continuing_subword_prefix: Option<String>,
    end_of_word_suffix: Option<String>,
    vocab: Table<u32, MOST_WORDS>,
    merges: Few<Pair, MOST_PAIRS>,
}

/// A pair is written `"a b"`, or `["a", "b"]`.
#[derive(Deserialize)]
#[serde(untagged)]
enum Pair {
    Spaced(String),
    Two(String, String),
}

/// The words of a model.
pub struct Words {
    /// Every word's bytes, one after another in the order of the words.
    text: Vec<u8>,
    /// Each word by its bytes in ascending order: where it begins, how long it
    /// is, its number.
    by_bytes: Vec<(u32, u16, u32)>,
    /// Two words that are made one, in ascending order: the pair, its rank (the
    /// lowest is made first) and the word it makes.
    pairs: Vec<(u64, u32, u32)>,
    /// The number of each single byte that has a word. One without is left out
    /// of a text, and its neighbours stand side by side: so does the library the
    /// lists are made with, where the list names nothing to stand for it.
    of_byte: [Option<u32>; 256],
    /// Words that are found in a text before it is split: runs of spaces, say.
    /// The longest first.
    added: Vec<AddedWord>,
}

/// A word that is found in a text before it is split.
pub struct AddedWord {
    /// It.
    pub text: String,
    /// Its number.
    pub id: u32,
    /// Whether it stands only where no character of a word is beside it.
    pub alone: bool,
}

fn pair(a: u32, b: u32) -> u64 {
    (u64::from(a) << 32) | u64::from(b)
}

/// The byte a character of the file stands for: the printable ones for
/// themselves, the others from U+0100 on, in their order.
fn byte_of(c: char) -> Option<u8> {
    let plain = |b: u32| matches!(b, 0x21..=0x7e | 0xa1..=0xac | 0xae..=0xff);
    let c = u32::from(c);
    if c < 256 {
        return plain(c).then_some(c as u8);
    }
    (0..=255u32).filter(|b| !plain(*b)).nth(c as usize - 256).map(|b| b as u8)
}

impl Words {
    /// The list in the file `bytes`, of a model whose table has `numbers` rows,
    /// and what the file says is done before and after.
    pub fn of(bytes: &[u8], numbers: usize) -> Result<(Words, Rules), Unusable> {
        let file: File =
            serde_json::from_slice(bytes).map_err(|e| Unusable(format!("the word list cannot be read: {e}")))?;
        let rules = file.rules()?;
        let marked = |m: &Option<String>| m.as_ref().is_some_and(|m| !m.is_empty());
        if marked(&file.model.continuing_subword_prefix) || marked(&file.model.end_of_word_suffix) {
            return unusable!("the word list marks where in a word a part stands, which is not known here");
        }
        if file.model.kind != "BPE" {
            return unusable!("the words of the list are made by `{}`, which is not known here", shown(&file.model.kind));
        }
        let said_for = file.model.unk_token.is_some() || file.model.byte_fallback;
        let (vocab, merges) = (file.model.vocab.0, file.model.merges.0);
        if vocab.len() > numbers {
            return unusable!("the word list has {} words, and the model {numbers}", vocab.len());
        }
        if (rules.begin as usize).max(rules.end as usize) >= numbers {
            return unusable!("a mark has a number the model has no row for");
        }
        // The bytes a character stands for, looked up once.
        let bytes_of: BTreeMap<char, u8> = (0..0x200u32)
            .filter_map(char::from_u32)
            .filter_map(|c| byte_of(c).map(|b| (c, b)))
            .collect();
        let mut taken = vec![false; numbers];
        let mut take = |id: u32, twice_ok: bool| -> Result<(), Unusable> {
            match taken.get_mut(id as usize) {
                Some(t) if !*t || twice_ok => {
                    *t = true;
                    Ok(())
                }
                Some(_) => unusable!("two words of the list have the number {id}"),
                None => unusable!("a word of the list has the number {id}, and the model has {numbers}"),
            }
        };
        let mut read: Vec<(Vec<u8>, u32)> = Vec::with_capacity(vocab.len());
        let mut added: Vec<AddedWord> = Vec::new();
        for (word, id) in vocab {
            if word.is_empty() || word.len() > MOST_WORD_BYTES {
                return unusable!("the word of number {id} is {} bytes long", word.len());
            }
            take(id, false)?;
            // A word the file writes with other characters is no piece of a text
            // and is only found whole, as one of those added.
            if let Some(b) = word.chars().map(|c| bytes_of.get(&c).copied()).collect::<Option<Vec<u8>>>() {
                read.push((b, id));
            }
        }
        for a in file.added_tokens.0 {
            if a.content.is_empty() || a.content.len() > MOST_WORD_BYTES {
                return unusable!("the added word of number {} is {} bytes long", a.id, a.content.len());
            }
            take(a.id, true)?;
            // A mark, such as the one a text begins with, is set by us and never
            // found in what somebody wrote: there it is text like any other.
            if !a.special {
                if a.lstrip || a.rstrip {
                    return unusable!("the added word of number {} stands for more than itself, which is not done here", a.id);
                }
                added.push(AddedWord {
                    text: a.content,
                    id: a.id,
                    alone: a.single_word,
                });
            }
        }
        added.sort_by(|a, b| b.text.len().cmp(&a.text.len()).then_with(|| a.text.cmp(&b.text)));
        read.sort_unstable();
        let mut list = Words {
            text: Vec::with_capacity(read.iter().map(|(w, _)| w.len()).sum()),
            by_bytes: Vec::with_capacity(read.len()),
            pairs: Vec::with_capacity(merges.len()),
            of_byte: [None; 256],
            added,
        };
        for (word, id) in read {
            let at = u32::try_from(list.text.len()).map_err(|_| Unusable("the word list is too long".into()))?;
            list.text.extend_from_slice(&word);
            list.by_bytes.push((at, word.len() as u16, id));
        }
        for b in 0..=255u8 {
            let id = list.number(&[b]);
            // Lists do without a byte: those no text holds, and rare ones. A
            // printable one they all have.
            if id.is_none() && (matches!(b, b' '..=b'~') || said_for) {
                return unusable!("the word list has no word for the byte {b}");
            }
            list.of_byte[usize::from(b)] = id;
        }
        let plain = |s: &str| s.chars().map(|c| bytes_of.get(&c).copied()).collect::<Option<Vec<u8>>>();
        for (rank, p) in merges.iter().enumerate() {
            let halves = match p {
                Pair::Spaced(s) => s.split_once(' '),
                Pair::Two(a, b) => Some((a.as_str(), b.as_str())),
            };
            let made = halves.and_then(|(a, b)| {
                let (mut a, b) = (plain(a)?, plain(b)?);
                let (x, y) = (list.number(&a)?, list.number(&b)?);
                a.extend_from_slice(&b);
                Some((pair(x, y), rank as u32, list.number(&a)?))
            });
            let Some(made) = made else {
                return unusable!("pair {rank} of the word list is not two words that make a third");
            };
            list.pairs.push(made);
        }
        list.pairs.sort_unstable();
        if list.pairs.windows(2).any(|w| w[0].0 == w[1].0) {
            return unusable!("a pair stands in the word list twice");
        }
        Ok((list, rules))
    }

    /// The number of the word that is `bytes`.
    #[must_use]
    pub fn number(&self, bytes: &[u8]) -> Option<u32> {
        let at = self
            .by_bytes
            .binary_search_by(|(from, len, _)| self.text[*from as usize..][..usize::from(*len)].cmp(bytes))
            .ok()?;
        Some(self.by_bytes[at].2)
    }

    /// The number of the byte `b`, if the list has a word for it.
    #[must_use]
    pub fn byte(&self, b: u8) -> Option<u32> {
        self.of_byte[usize::from(b)]
    }

    /// What `a` and `b` are made, and how early.
    #[must_use]
    pub fn made(&self, a: u32, b: u32) -> Option<(u32, u32)> {
        let at = self.pairs.binary_search_by_key(&pair(a, b), |p| p.0).ok()?;
        Some((self.pairs[at].1, self.pairs[at].2))
    }

    /// The added words, the longest first.
    #[must_use]
    pub fn added(&self) -> &[AddedWord] {
        &self.added
    }

    /// What the list takes in memory, in bytes.
    #[must_use]
    pub fn held(&self) -> usize {
        self.text.capacity()
            + self.by_bytes.capacity() * size_of::<(u32, u16, u32)>()
            + self.pairs.capacity() * size_of::<(u64, u32, u32)>()
            + self.added.iter().map(|w| w.text.capacity() + size_of::<AddedWord>()).sum::<usize>()
            + size_of::<Words>()
    }
}
