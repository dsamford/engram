//! A question of the language of [`crate::fulltext::query`], answered: what each document is asked, by the index's
//! postings and by a scan alike.
//!
//! [`Asking`] is the question made for an index's fields: its words and beginnings numbered, a field the index does not
//! have asked of no document. The two that answer it gather the same facts of a document ([`Facts`]) and score it by
//! the one function ([`Asking::score`]), so both add the same numbers in the same order.
//!
//! # What is scored how
//!
//! | asked | its score |
//! |---|---|
//! | a word | its share in each field, as in a question of plain words |
//! | a phrase | the sum of its words' weights, by how often the phrase stands in the field |
//! | `lat*`, `title:*`, `*:*` | 1 for each field it holds in |
//! | clauses in parentheses | the sum of those that hold |
//!
//! each times its `^` number. A document that is found with a score of 0 (`a^0`) is found.
//!
//! # A phrase
//!
//! The postings say how often a word stands in a field, and not where. A field that has all of a phrase's words is read
//! again, by whoever asks, and its words are compared in order. A stop word in a phrase is any one word there, as it is a
//! place without a word in the field: `"lord of rings"` finds `lord in rings`, and not `lord rings`.

use std::cmp::Reverse;
use std::collections::binary_heap::PeekMut;
use std::collections::{BTreeMap, BTreeSet, BinaryHeap, VecDeque};

use super::{B, Corpus, DocLen, Entry, FieldId, HIT_BYTES, Hit, K1, LIST_BYTES, Pace, Postings, Ranked, TermIndex, idf, tf_factor};
use crate::fulltext::analyzers::{ReadBy, Step};
use crate::fulltext::query::{Asked, Leaf, Occur, Sign, What};

/// What a word of a question takes beside its bytes while it is numbered and held.
const WORD_BYTES: u64 = 128;

/// What a word or a beginning asked of a field takes: its place among them.
const PAIR_BYTES: u64 = 64;

/// Why a question is not answered.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Unanswered<E> {
    /// It has a form no index answers yet: what is not supported, and what is.
    Refused(&'static str),
    /// What the caller answered with.
    Ended(E),
}

/// The fields a part of a question is asked of.
#[derive(Debug, Clone, Copy)]
enum Fields {
    Each,
    One(usize),
    /// It names one the index does not have.
    None,
}

impl Fields {
    fn of(self, all: usize) -> std::ops::Range<usize> {
        match self {
            Fields::Each => 0..all,
            Fields::One(f) => f..f + 1,
            Fields::None => 0..0,
        }
    }
}

#[derive(Debug)]
struct Part {
    boost: f64,
    asks: Asks,
}

#[derive(Debug)]
enum Asks {
    /// Every document.
    Every,
    /// Every document with a word in the field.
    AnyWord(Fields),
    /// Any of these words, by number, one that repeats at each of its places.
    Words(Fields, Vec<usize>),
    /// A word that begins so, by number.
    Beginning(Fields, usize),
    /// A phrase, by number.
    Phrase(Fields, usize),
    Group(Vec<(Occur, Part)>),
}

#[derive(Debug)]
struct Phrase {
    /// Its words, by number.
    words: Vec<usize>,
    /// For each word, how many of the phrase's first words end with the ones before it: where to go on comparing after
    /// one that does not match.
    back: Vec<usize>,
    /// Its places from its first word to its last, each with the word's number, where a stop word stands between them.
    gaps: Option<Vec<Option<usize>>>,
}

impl Phrase {
    /// The phrase whose places are `places`, `None` a stop word's. One before the first word or after the last asks for
    /// nothing.
    fn of(places: &[Option<usize>]) -> Phrase {
        let words: Vec<usize> = places.iter().copied().flatten().collect();
        let first = places.iter().position(Option::is_some).unwrap_or(0);
        let end = places.iter().rposition(Option::is_some).map_or(0, |last| last + 1);
        let places = places.get(first..end).unwrap_or_default();
        let gaps = (places.len() > words.len()).then(|| places.to_vec());
        let mut back = vec![0; words.len()];
        let mut same = 0;
        for i in 1..words.len() {
            while same > 0 && words[i] != words[same] {
                same = back[same - 1];
            }
            if words[i] == words[same] {
                same += 1;
            }
            back[i] = same;
        }
        Phrase { words, back, gaps }
    }
}

/// A question, made for an index's fields.
#[derive(Debug)]
pub struct Asking {
    by: ReadBy,
    fields: usize,
    words: Vec<String>,
    number: BTreeMap<String, usize>,
    beginnings: Vec<String>,
    phrases: Vec<Phrase>,
    /// The words asked of each field: `(field, word)`.
    words_in: BTreeSet<(usize, usize)>,
    /// The beginnings asked of each field: `(field, beginning)`.
    beginnings_in: BTreeSet<(usize, usize)>,
    /// Whether a document may be found that has none of the words.
    walks_all: bool,
    root: Part,
}

/// What is known of one document.
#[derive(Debug, Default)]
pub struct Facts {
    /// By field, each word of the question it has, by number and ascending, with how often.
    pub found: Vec<Vec<(usize, u32)>>,
    /// The beginnings a word of it has, as `(field, beginning)`, ascending.
    pub begun: Vec<(usize, usize)>,
}

/// What a question's words weigh in a corpus.
#[derive(Debug)]
pub struct Weights {
    docs: u64,
    words: usize,
    idf: Vec<f64>,
    avgdl: Vec<f64>,
}

impl Weights {
    /// The word numbered `word` is in `df` documents' field `field`.
    pub fn weigh(&mut self, field: usize, word: usize, df: u64) {
        self.idf[field * self.words + word] = idf(self.docs, df);
    }

    fn of(&self, field: usize, word: usize) -> f64 {
        self.idf[field * self.words + word]
    }
}

/// What reads the text of a document's field again, for its phrases.
pub type Texts<'r, E> = dyn FnMut(&[u8], usize) -> Result<Option<String>, E> + 'r;

struct Making<'m, 'p, 'h, E> {
    names: &'m [String],
    out: Asking,
    pace: &'p mut Pace<'h, E>,
}

impl<E> Making<'_, '_, '_, E> {
    fn holds(&mut self, bytes: u64) -> Result<(), Unanswered<E>> {
        self.pace.holds(bytes).map_err(Unanswered::Ended)
    }

    fn words(&mut self, text: &str) -> Result<Vec<usize>, Unanswered<E>> {
        Ok(self.places(text)?.into_iter().flatten().collect())
    }

    /// The words of `text`, by number and in their order: `None` where a stop word stands.
    fn places(&mut self, text: &str) -> Result<Vec<Option<usize>>, Unanswered<E>> {
        let mut numbers = Vec::new();
        for step in self.out.by.question.steps(text) {
            self.pace.steps(1).map_err(Unanswered::Ended)?;
            if step == Step::Between {
                continue;
            }
            self.holds(2 * std::mem::size_of::<Option<usize>>() as u64)?;
            let Step::Word(word) = step else {
                numbers.push(None);
                continue;
            };
            let number = match self.out.number.get(&word) {
                Some(&n) => n,
                None => {
                    self.holds(WORD_BYTES + 2 * word.len() as u64)?;
                    let n = self.out.words.len();
                    self.out.words.push(word.clone());
                    self.out.number.insert(word, n);
                    n
                }
            };
            numbers.push(Some(number));
        }
        Ok(numbers)
    }

    /// `asked`, whose documents are `wanted` or are those to be left out.
    fn part(&mut self, asked: &Asked, wanted: bool) -> Result<Part, Unanswered<E>> {
        self.holds(2 * std::mem::size_of::<(Occur, Part)>() as u64)?;
        let asks = match &asked.what {
            What::Every => {
                self.out.walks_all |= wanted;
                Asks::Every
            }
            What::Group(clauses) => {
                let mut parts = Vec::with_capacity(clauses.len());
                for (occur, a) in clauses {
                    parts.push((*occur, self.part(a, wanted && *occur != Occur::Not)?));
                }
                Asks::Group(parts)
            }
            What::Leaf { field, leaf } => {
                let fields = match field {
                    None => Fields::Each,
                    Some(name) => self.names.iter().position(|n| **n == **name).map_or(Fields::None, Fields::One),
                };
                self.leaf(fields, leaf, wanted)?
            }
        };
        Ok(Part { boost: f64::from(asked.boost), asks })
    }

    fn leaf(&mut self, fields: Fields, leaf: &Leaf, wanted: bool) -> Result<Asks, Unanswered<E>> {
        let within = fields.of(self.names.len());
        Ok(match leaf {
            Leaf::Words(text) => {
                let words = self.words(text)?;
                self.holds(PAIR_BYTES * (within.len() * words.len()) as u64)?;
                self.out.words_in.extend(within.flat_map(|f| words.iter().map(move |w| (f, *w))));
                Asks::Words(fields, words)
            }
            Leaf::Phrase { slop: 1.., .. } => {
                return Err(Unanswered::Refused(
                    "a number after a phrase's `~` is not supported (a phrase is found word after word, as it is written)",
                ));
            }
            Leaf::Phrase { text, slop: 0 } => {
                let places = self.places(text)?;
                // Its places a second time, and as many again while they are compared.
                self.holds((PAIR_BYTES * within.len() as u64 + 48) * places.len() as u64)?;
                let phrase = Phrase::of(&places);
                self.out.words_in.extend(within.flat_map(|f| phrase.words.iter().map(move |w| (f, *w))));
                self.out.phrases.push(phrase);
                Asks::Phrase(fields, self.out.phrases.len() - 1)
            }
            Leaf::Prefix(start) => self.beginning(fields, start.clone())?,
            Leaf::Shape(signs) => match signs.as_slice() {
                [Sign::Many] => {
                    self.out.walks_all |= wanted;
                    Asks::AnyWord(fields)
                }
                // `lat**` begins as `lat*` does.
                [letters @ .., Sign::Many] if letters.iter().all(|s| matches!(s, Sign::One(_))) => {
                    let start = letters.iter().filter_map(|s| if let Sign::One(c) = s { Some(*c) } else { None }).collect();
                    self.beginning(fields, start)?
                }
                _ => {
                    return Err(Unanswered::Refused(
                        "`?` in a word, and `*` before or inside one, are not supported (`*` at the end of a word is)",
                    ));
                }
            },
            Leaf::Near { .. } => {
                return Err(Unanswered::Refused("`~` after a word, for words like it, is not supported"));
            }
            Leaf::Between { .. } => return Err(Unanswered::Refused("a range of words, `[a TO b]`, is not supported")),
        })
    }

    fn beginning(&mut self, fields: Fields, start: String) -> Result<Asks, Unanswered<E>> {
        let within = fields.of(self.names.len());
        self.holds(WORD_BYTES + start.len() as u64 + PAIR_BYTES * within.len() as u64)?;
        let n = self.out.beginnings.len();
        self.out.beginnings.push(start);
        self.out.beginnings_in.extend(within.map(|f| (f, n)));
        Ok(Asks::Beginning(fields, n))
    }
}

impl Asking {
    /// `asked`, of an index over the properties `names`, in their order, with the analyzer an index has where none is
    /// named.
    ///
    /// # Errors
    /// [`Unanswered`].
    pub fn of<E>(asked: &Asked, names: &[String], pace: &mut Pace<'_, E>) -> Result<Asking, Unanswered<E>> {
        Asking::by(ReadBy::default(), asked, names, pace)
    }

    /// [`Asking::of`], by the analyzers `by`: `asked` was read by its question's
    /// ([`crate::fulltext::query::read_by`]).
    ///
    /// # Errors
    /// [`Unanswered`].
    pub fn by<E>(by: ReadBy, asked: &Asked, names: &[String], pace: &mut Pace<'_, E>) -> Result<Asking, Unanswered<E>> {
        let out = Asking {
            by,
            fields: names.len(),
            words: Vec::new(),
            number: BTreeMap::new(),
            beginnings: Vec::new(),
            phrases: Vec::new(),
            words_in: BTreeSet::new(),
            beginnings_in: BTreeSet::new(),
            walks_all: false,
            root: Part { boost: 1.0, asks: Asks::Group(Vec::new()) },
        };
        let mut making = Making { names, out, pace };
        let root = making.part(asked, true)?;
        Ok(Asking { root, ..making.out })
    }

    /// The facts of a document no word of which was looked at.
    #[must_use]
    pub fn no_facts(&self) -> Facts {
        Facts { found: vec![Vec::new(); self.fields], begun: Vec::new() }
    }

    /// Adds what the word `term`, `times` in a document's field `field`, is to this question, and tells whether it is
    /// one of the question's own, by number. The words of a field come in their order.
    pub fn meet(&self, facts: &mut Facts, field: usize, term: &str, times: u32) -> Option<usize> {
        for (n, start) in self.beginnings.iter().enumerate() {
            if term.starts_with(start.as_str()) && self.beginnings_in.contains(&(field, n)) {
                if let Err(at) = facts.begun.binary_search(&(field, n)) {
                    facts.begun.insert(at, (field, n));
                }
            }
        }
        let word = self.number.get(term).copied().filter(|w| self.words_in.contains(&(field, *w)))?;
        if let Err(at) = facts.found[field].binary_search_by_key(&word, |(w, _)| *w) {
            facts.found[field].insert(at, (word, times));
        }
        Some(word)
    }

    /// What `pace` is told of for [`Asking::weights`].
    ///
    /// # Errors
    /// What `pace`'s caller answered with.
    pub fn weights<E>(&self, corpus: &Corpus, pace: &mut Pace<'_, E>) -> Result<Weights, E> {
        let all = self.fields.saturating_mul(self.words.len());
        pace.holds(8 * all as u64)?;
        Ok(Weights {
            docs: corpus.docs,
            words: self.words.len(),
            idf: vec![0.0; all],
            avgdl: (0..self.fields).map(|f| corpus.avgdl(f as FieldId)).collect(),
        })
    }

    /// The words asked of a field, as `(field, word)`.
    pub fn words_in(&self) -> impl Iterator<Item = (usize, usize)> + '_ {
        self.words_in.iter().copied()
    }

    /// **THE ONE SCORE**, or `None` where the document is not one that is asked for. `dl[field]` is the field's length;
    /// `body` is handed to `texts`, which reads a field again for a phrase.
    ///
    /// # Errors
    /// What `texts` or `pace`'s caller answered with.
    pub fn score<E>(
        &self,
        body: &[u8],
        facts: &Facts,
        dl: &[u32],
        weights: &Weights,
        texts: &mut Texts<'_, E>,
        pace: &mut Pace<'_, E>,
    ) -> Result<Option<f64>, E> {
        Scoring { asking: self, body, facts, dl, weights, texts, pace }.part(&self.root)
    }
}

struct Scoring<'s, 't, 'p, 'h, E> {
    asking: &'s Asking,
    body: &'s [u8],
    facts: &'s Facts,
    dl: &'s [u32],
    weights: &'s Weights,
    texts: &'s mut Texts<'t, E>,
    pace: &'p mut Pace<'h, E>,
}

impl<E> Scoring<'_, '_, '_, '_, E> {
    fn times(&self, field: usize, word: usize) -> u32 {
        let found = &self.facts.found[field];
        found.binary_search_by_key(&word, |(w, _)| *w).map_or(0, |i| found[i].1)
    }

    fn share(&self, weight: f64, times: u32, field: usize) -> f64 {
        let dl = self.dl.get(field).copied().unwrap_or(0);
        weight * tf_factor(times, dl, self.weights.avgdl[field], K1, B)
    }

    fn part(&mut self, part: &Part) -> Result<Option<f64>, E> {
        self.pace.steps(1)?;
        let all = self.asking.fields;
        let mut sum = 0.0;
        let mut holds = false;
        match &part.asks {
            Asks::Every => (sum, holds) = (1.0, true),
            Asks::AnyWord(fields) => {
                for _ in fields.of(all).filter(|f| self.dl.get(*f).is_some_and(|len| *len > 0)) {
                    (sum, holds) = (sum + 1.0, true);
                }
            }
            Asks::Beginning(fields, n) => {
                for _ in fields.of(all).filter(|f| self.facts.begun.binary_search(&(*f, *n)).is_ok()) {
                    (sum, holds) = (sum + 1.0, true);
                }
            }
            Asks::Words(fields, words) => {
                self.pace.steps(words.len())?;
                for word in words {
                    for f in fields.of(all) {
                        let times = self.times(f, *word);
                        if times > 0 {
                            (sum, holds) = (sum + self.share(self.weights.of(f, *word), times, f), true);
                        }
                    }
                }
            }
            Asks::Phrase(fields, n) => {
                let phrase = &self.asking.phrases[*n];
                self.pace.steps(phrase.words.len())?;
                for f in fields.of(all) {
                    if phrase.words.iter().any(|w| self.times(f, *w) == 0) {
                        continue;
                    }
                    let Some(text) = (self.texts)(self.body, f)? else { continue };
                    let times = self.occurrences(phrase, &text)?;
                    if times > 0 {
                        let weight = phrase.words.iter().map(|w| self.weights.of(f, *w)).sum::<f64>();
                        (sum, holds) = (sum + self.share(weight, times, f), true);
                    }
                }
            }
            Asks::Group(clauses) => {
                // What a document has to have and may not have comes first: it spares the reading of a phrase.
                let mut required = false;
                for (_, p) in clauses.iter().filter(|(o, _)| *o == Occur::Must) {
                    let Some(score) = self.part(p)? else { return Ok(None) };
                    (sum, required) = (sum + score, true);
                }
                for (_, p) in clauses.iter().filter(|(o, _)| *o == Occur::Not) {
                    if self.part(p)?.is_some() {
                        return Ok(None);
                    }
                }
                holds = required;
                for (_, p) in clauses.iter().filter(|(o, _)| *o == Occur::Should) {
                    if let Some(score) = self.part(p)? {
                        (sum, holds) = (sum + score, true);
                    }
                }
            }
        }
        Ok(holds.then_some(sum * part.boost))
    }

    /// How often `phrase` stands in `text`: `a a` twice in `a a a`.
    fn occurrences(&mut self, phrase: &Phrase, text: &str) -> Result<u32, E> {
        if let Some(places) = &phrase.gaps {
            return self.occurrences_over_gaps(places, text);
        }
        let asking = self.asking;
        let (mut times, mut same) = (0u32, 0usize);
        for step in asking.by.documents.steps(text) {
            self.pace.steps(1)?;
            let word = match step {
                Step::Between => continue,
                Step::Stopped => None,
                Step::Word(word) => asking.number.get(&word),
            };
            while same > 0 && word != Some(&phrase.words[same]) {
                same = phrase.back[same - 1];
            }
            if word == Some(&phrase.words[same]) {
                same += 1;
            }
            if same == phrase.words.len() {
                times = times.saturating_add(1);
                same = phrase.back[same - 1];
            }
        }
        Ok(times)
    }

    /// [`Scoring::occurrences`] of a phrase with stop words in it: the text's last places are held, as many as the
    /// phrase has, and compared at each.
    fn occurrences_over_gaps(&mut self, places: &[Option<usize>], text: &str) -> Result<u32, E> {
        let asking = self.asking;
        let mut times = 0u32;
        let mut last: VecDeque<Option<usize>> = VecDeque::with_capacity(places.len());
        for step in asking.by.documents.steps(text) {
            self.pace.steps(1)?;
            let word = match step {
                Step::Between => continue,
                Step::Stopped => None,
                Step::Word(word) => asking.number.get(&word).copied(),
            };
            if last.len() == places.len() {
                last.pop_front();
            }
            last.push_back(word);
            if last.len() < places.len() {
                continue;
            }
            let same = places.iter().zip(&last).take_while(|(asked, has)| asked.is_none() || asked == has).count();
            self.pace.steps(same)?;
            times = times.saturating_add(u32::from(same == places.len()));
        }
        Ok(times)
    }
}

/// What gives a search the documents to look at, ascending, each once.
enum Source<'a> {
    Word(Postings<'a>),
    /// Those with a word that begins so: a field and a beginning, by number.
    Beginning(std::vec::IntoIter<&'a [u8]>, (usize, usize)),
    All(std::slice::Iter<'a, DocLen>),
}

impl<'a> Source<'a> {
    fn advance(&mut self, walked: &mut usize) -> Option<&'a [u8]> {
        match self {
            Source::Word(postings) => postings.advance(walked),
            Source::Beginning(bodies, _) => {
                *walked += 1;
                bodies.next()
            }
            Source::All(docs) => {
                *walked += 1;
                docs.next().map(|d| &d.body[..])
            }
        }
    }
}

/// The entries of `entries`, which are sorted, whose word in `field` begins with `start`.
fn beginning_with<'a>(entries: &'a [Entry], field: FieldId, start: &str) -> &'a [Entry] {
    let lo = entries.partition_point(|(key, _, _)| (key.field, key.term.as_str()) < (field, start));
    let entries = &entries[lo..];
    let hi = entries.partition_point(|(key, _, _)| key.field == field && key.term.starts_with(start));
    &entries[..hi]
}

impl TermIndex {
    /// Answer `asking`, the best `k` of its documents where `k` is given, in the order of [`TermIndex::query`]: the
    /// higher score, and between equal ones the lesser body.
    ///
    /// The documents of every word and field are walked side by side, as [`TermIndex::query_held`] walks them. Those of
    /// a beginning (`lat*`) are gathered before, one place for each posting.
    ///
    /// # Errors
    /// What `texts` or `pace`'s caller answered with.
    pub fn asked_held<E>(
        &self,
        asking: &Asking,
        k: Option<usize>,
        texts: &mut Texts<'_, E>,
        pace: &mut Pace<'_, E>,
    ) -> Result<Vec<Hit>, E> {
        let mut weights = asking.weights(&self.corpus, pace)?;
        let mut walked = 0usize;
        let mut sources: Vec<Source<'_>> = Vec::new();
        // By field and then by word, the order a document's facts are met in.
        for (field, word) in asking.words_in() {
            pace.steps(1)?;
            let mut postings = self.postings(field as FieldId, &asking.words[word]);
            postings.word = word;
            let mut counted = postings.clone();
            let mut df = 0u64;
            while counted.advance(&mut walked).is_some() {
                df += 1;
                pace.steps(std::mem::take(&mut walked))?;
            }
            pace.steps(std::mem::take(&mut walked))?;
            if df > 0 {
                weights.weigh(field, word, df);
                pace.holds(LIST_BYTES)?;
                sources.push(Source::Word(postings));
            }
        }
        for &(field, n) in &asking.beginnings_in {
            let start = &asking.beginnings[n];
            let mut bodies: Vec<&[u8]> = Vec::new();
            for (entries, in_base) in [(&self.entries[..], true), (&self.added[..], false)] {
                for (_, body, _) in beginning_with(entries, field as FieldId, start) {
                    pace.steps(1)?;
                    if in_base && self.base_is_stale(body) {
                        continue;
                    }
                    pace.holds(2 * std::mem::size_of::<&[u8]>() as u64)?;
                    bodies.push(body);
                }
            }
            bodies.sort_unstable();
            bodies.dedup();
            pace.holds(LIST_BYTES)?;
            sources.push(Source::Beginning(bodies.into_iter(), (field, n)));
        }
        if asking.walks_all {
            sources.push(Source::All(self.docs.iter()));
        }

        // The document each source stands at, the least first.
        let mut heads: BinaryHeap<Reverse<(&[u8], usize)>> = BinaryHeap::with_capacity(sources.len());
        for (i, source) in sources.iter_mut().enumerate() {
            if let Some(body) = source.advance(&mut walked) {
                heads.push(Reverse((body, i)));
            }
            pace.steps(std::mem::take(&mut walked))?;
        }
        let mut facts = asking.no_facts();
        // The worst of the hits kept is at the top.
        let mut best: BinaryHeap<Ranked<'_>> = BinaryHeap::new();
        while let Some(&Reverse((body, _))) = heads.peek() {
            facts.found.iter_mut().for_each(Vec::clear);
            facts.begun.clear();
            while let Some(mut head) = heads.peek_mut() {
                let Reverse((at, i)) = *head;
                if at != body {
                    break;
                }
                let source = &mut sources[i];
                match source {
                    Source::Word(p) => facts.found[p.field].push((p.word, p.tf)),
                    Source::Beginning(_, begun) => facts.begun.push(*begun),
                    Source::All(_) => {}
                }
                match source.advance(&mut walked) {
                    Some(next) => *head = Reverse((next, i)),
                    None => {
                        PeekMut::pop(head);
                    }
                }
                pace.steps(std::mem::take(&mut walked) + 1)?;
            }
            let Some(dl) = self.doc_len(body) else {
                continue;
            };
            let Some(score) = asking.score(body, &facts, dl, &weights, texts, pace)? else {
                continue;
            };
            let hit = Ranked { score, body };
            if k.is_some_and(|k| best.len() >= k) {
                if let Some(mut worst) = best.peek_mut() {
                    if hit < *worst {
                        *worst = hit;
                    }
                }
            } else {
                pace.holds(HIT_BYTES + body.len() as u64)?;
                best.push(hit);
            }
        }
        pace.tell()?;
        Ok(best.into_sorted_vec().into_iter().map(|hit| Hit { body: hit.body.to_vec(), score: hit.score }).collect())
    }
}
