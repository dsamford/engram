//! A full-text question, read once: its words, and what holding and answering
//! it is told of as it goes.
//!
//! A word a question repeats is one word with several places. It is looked up
//! once and held once; its places are kept because a score is a sum of
//! floating-point numbers, whose last bits depend on the order they are added
//! in, and that order is the question's.

use std::collections::BTreeMap;

use super::{B, Corpus, FieldId, K1, idf, tf_factor};
use crate::fulltext::analyzers::{Analyzer, Step};

/// What each word of a question takes beside its bytes: its place in the map
/// that finds it again, in the list of the words, and in their order.
const WORD_BYTES: u64 = 128;

/// What each place of a question takes while it is read: a number, in a list
/// that doubles as it grows.
const PLACE_BYTES: u64 = 2 * std::mem::size_of::<usize>() as u64;

/// What a search tells its caller as it goes: the bytes it holds, at every
/// [`Pace::STEPS`] steps and every [`Pace::BYTES`] more it is about to hold.
/// The caller ends the search by answering with an error, which the search
/// answers with in turn, and nothing it found is handed over.
pub struct Pace<'h, E> {
    hears: &'h mut dyn FnMut(u64) -> Result<(), E>,
    held: u64,
    told: u64,
    steps: usize,
}

impl<'h, E> Pace<'h, E> {
    /// The steps between two tellings: pieces of the question read, words
    /// looked up, postings walked.
    pub const STEPS: usize = 1024;

    /// The bytes between two tellings.
    pub const BYTES: u64 = 64 * 1024;

    /// A pace told to `hears`: the bytes held in all.
    pub fn new(hears: &'h mut dyn FnMut(u64) -> Result<(), E>) -> Pace<'h, E> {
        Pace {
            hears,
            held: 0,
            told: 0,
            steps: 0,
        }
    }

    /// `n` steps taken.
    ///
    /// # Errors
    /// What the caller answered with.
    pub fn steps(&mut self, n: usize) -> Result<(), E> {
        self.steps = self.steps.saturating_add(n);
        if self.steps < Self::STEPS {
            return Ok(());
        }
        self.tell()
    }

    /// `more` bytes about to be held.
    ///
    /// # Errors
    /// What the caller answered with.
    pub fn holds(&mut self, more: u64) -> Result<(), E> {
        self.held = self.held.saturating_add(more);
        if self.held - self.told < Self::BYTES {
            return Ok(());
        }
        self.tell()
    }

    /// The bytes held in all, told now.
    ///
    /// # Errors
    /// What the caller answered with.
    pub fn tell(&mut self) -> Result<(), E> {
        self.steps = 0;
        self.told = self.held;
        (self.hears)(self.held)
    }
}

/// Where each word of a question that repeats one stands in it.
struct Places {
    /// Where each word's places begin in `at`, and one past the last's.
    starts: Vec<usize>,
    /// Each word's places, ascending, one word's after another's.
    at: Vec<usize>,
}

impl Places {
    fn of(&self, word: usize) -> &[usize] {
        &self.at[self.starts[word]..self.starts[word + 1]]
    }
}

/// A question's different words, numbered in the order they first stand in
/// it, and their places where it repeats one.
pub struct Question {
    words: Vec<String>,
    /// The words' numbers, by the words' own order.
    by_word: Vec<usize>,
    /// `None` where every word stands once: then a word's number is its place.
    places: Option<Places>,
    /// How many places there are.
    len: usize,
}

impl Question {
    /// Read `text` by `analyzer`: the one the index's documents are read by,
    /// where the question names no other.
    ///
    /// # Errors
    /// What `pace`'s caller answered with.
    pub fn of<E>(text: &str, analyzer: Analyzer, pace: &mut Pace<'_, E>) -> Result<Question, E> {
        let mut seen: BTreeMap<String, usize> = BTreeMap::new();
        let mut order: Vec<usize> = Vec::new();
        for step in analyzer.steps_of_words(text) {
            pace.steps(1)?;
            let Step::Word(word) = step else {
                continue;
            };
            pace.holds(PLACE_BYTES)?;
            let number = match seen.get(&word) {
                Some(&n) => n,
                None => {
                    pace.holds(WORD_BYTES + word.len() as u64)?;
                    let n = seen.len();
                    seen.insert(word, n);
                    n
                }
            };
            order.push(number);
        }
        let mut words = vec![String::new(); seen.len()];
        let mut by_word = Vec::with_capacity(seen.len());
        for (word, n) in seen {
            by_word.push(n);
            words[n] = word;
        }
        let len = order.len();
        let places = if len == words.len() {
            None
        } else {
            pace.holds((2 * words.len() + 2 + len) as u64 * std::mem::size_of::<usize>() as u64)?;
            let mut starts = vec![0usize; words.len() + 1];
            for &n in &order {
                starts[n + 1] += 1;
            }
            let mut before = 0;
            for start in &mut starts {
                before += *start;
                *start = before;
            }
            let mut free = starts.clone();
            let mut at = vec![0usize; len];
            for (place, &n) in order.iter().enumerate() {
                at[free[n]] = place;
                free[n] += 1;
            }
            Some(Places { starts, at })
        };
        Ok(Question {
            words,
            by_word,
            places,
            len,
        })
    }

    /// The different words, each at its number.
    #[must_use]
    pub fn words(&self) -> &[String] {
        &self.words
    }

    /// Whether the question holds no word.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.words.is_empty()
    }

    /// The number of `word`, if the question has it.
    #[must_use]
    pub fn find(&self, word: &str) -> Option<usize> {
        self.by_word
            .binary_search_by(|&n| self.words[n].as_str().cmp(word))
            .ok()
            .map(|i| self.by_word[i])
    }

    /// How often the question has the word numbered `word`.
    #[must_use]
    pub fn times(&self, word: usize) -> usize {
        self.places.as_ref().map_or(1, |p| p.of(word).len())
    }
}

/// A question, planned once against a corpus.
///
/// A word counts as often as the question has it, so `'rust rust'` scores
/// twice, as a Lucene boolean query's does.
pub struct QueryPlan {
    question: Question,
    docs: u64,
    /// Each field's words' inverse document frequencies, one field's after
    /// another's.
    idf: Vec<f64>,
    /// By field.
    avgdl: Vec<f64>,
}

impl QueryPlan {
    /// Plan `question` against `corpus`, no word weighed yet
    /// ([`QueryPlan::weigh`]).
    ///
    /// # Errors
    /// What `pace`'s caller answered with.
    pub fn new<E>(fields: usize, question: Question, corpus: &Corpus, pace: &mut Pace<'_, E>) -> Result<QueryPlan, E> {
        let weights = fields.saturating_mul(question.words.len());
        pace.holds(8 * weights as u64)?;
        if question.places.is_some() {
            // What `QueryPlan::score` puts in order for one document.
            pace.holds(question.len as u64 * 2 * std::mem::size_of::<(usize, f64)>() as u64)?;
        }
        Ok(QueryPlan {
            docs: corpus.docs,
            idf: vec![0.0; weights],
            avgdl: (0..fields).map(|f| corpus.avgdl(f as FieldId)).collect(),
            question,
        })
    }

    /// The question planned.
    #[must_use]
    pub fn question(&self) -> &Question {
        &self.question
    }

    /// The word numbered `word` is in `df` documents' field `field`.
    pub fn weigh(&mut self, field: usize, word: usize, df: u64) {
        self.idf[field * self.question.words.len() + word] = idf(self.docs, df);
    }

    /// The steps [`QueryPlan::score`] may take past the words it is given.
    #[must_use]
    pub fn repeats(&self) -> usize {
        if self.question.places.is_some() { self.question.len } else { 0 }
    }

    /// **THE ONE SUMMATION.** `found[field]` holds each word of the question
    /// the document's field has, by number and ascending, with how often;
    /// `dl[field]` the field's length. `order` is scratch.
    ///
    /// Fields in declaration order, then the question's places in order, a
    /// repeated word added at each of its own. The index and the scan both
    /// call this, so both execute the identical sequence of `f64` additions
    /// and a differential test can compare exactly rather than with an
    /// epsilon — an epsilon large enough to absorb a reordering is large
    /// enough to stop catching a real scoring change.
    #[must_use]
    pub fn score(&self, found: &[Vec<(usize, u32)>], dl: &[u32], order: &mut Vec<(usize, f64)>) -> f64 {
        let mut acc = 0.0;
        for (f, row) in found.iter().enumerate().take(self.avgdl.len()) {
            let d = dl.get(f).copied().unwrap_or(0);
            let share = |word: usize, tf: u32| {
                self.idf[f * self.question.words.len() + word] * tf_factor(tf, d, self.avgdl[f], K1, B)
            };
            match (&self.question.places, row.as_slice()) {
                (None, row) => {
                    for &(word, tf) in row {
                        acc += share(word, tf);
                    }
                }
                (Some(places), &[(word, tf)]) => {
                    let each = share(word, tf);
                    for _ in places.of(word) {
                        acc += each;
                    }
                }
                (Some(places), row) => {
                    order.clear();
                    for &(word, tf) in row {
                        let each = share(word, tf);
                        order.extend(places.of(word).iter().map(|&at| (at, each)));
                    }
                    order.sort_unstable_by_key(|&(at, _)| at);
                    for &(_, each) in order.iter() {
                        acc += each;
                    }
                }
            }
        }
        acc
    }
}
