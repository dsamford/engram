//! A FULL-TEXT RANKING IS THE SUM OVER THE QUESTION'S WORDS AS WRITTEN, TO THE
//! LAST BIT, AND WHAT THE SEARCH HOLDS FOR IT IS TOLD AS IT GOES.
//!
//! [`as_written`] scores every document from its own text, a number for every
//! place of the question in every field, added field by field and place by
//! place. The index walks its postings instead, looks a repeated word up once
//! and keeps nothing for a document it has passed; random questions over
//! random documents, with changes laid over the index in between, are ranked
//! by both, and every score is compared by its bits.
//!
//! What a search holds grows with the question's different words and with the
//! hits it keeps, not with the documents it meets; and a caller that answers a
//! telling with an error ends it there.

use std::collections::BTreeMap;

use engram_key::value::Tag;
use engram_key::{KeyPrefix, Kind, Namespace, Partition, Realm};
use engram_store::term::{B, DocChange, FieldContent, K1, Pace, TermIndex, idf, tf_factor};
use engram_store::text::{analyse, term_freqs};
use engram_store::{PropertyId, Record, Store, StoredValue};

const FIELDS: [PropertyId; 2] = [PropertyId(7), PropertyId(8)];

/// Each document's two texts, by its body.
type Texts = BTreeMap<Vec<u8>, [String; 2]>;

/// A text as read: how often it has each word, and its length in words.
type Read = (BTreeMap<String, u32>, u32);

fn group() -> KeyPrefix {
    KeyPrefix {
        realm: Realm(1),
        namespace: Namespace(1),
        kind: Kind::NODE,
        partition: Partition(1),
    }
}

fn string(s: &str) -> Vec<u8> {
    let mut out = vec![Tag::STRING.byte()];
    out.extend_from_slice(&(s.len() as u32).to_le_bytes());
    out.extend_from_slice(s.as_bytes());
    out
}

fn index_of(texts: &Texts) -> (Store, TermIndex) {
    let s = Store::new();
    for (body, fields) in texts {
        let mut r = Record::new();
        for (prop, text) in FIELDS.iter().zip(fields) {
            r.set(*prop, string(text));
        }
        s.put(&group(), body, StoredValue::Plain(r.encode())).expect("row");
    }
    let idx = TermIndex::build_over(&s, &group(), FIELDS.to_vec(), s.now_ts(), texts.keys().cloned());
    (s, idx)
}

/// A generator with a seed, so every run asks the same.
struct Rng(u64);

impl Rng {
    fn below(&mut self, n: usize) -> usize {
        self.0 = self.0.wrapping_mul(6_364_136_223_846_793_005).wrapping_add(1_442_695_040_888_963_407);
        ((self.0 >> 33) as usize) % n
    }

    /// Up to `most` words of a vocabulary of `of`, the early ones often.
    fn text(&mut self, most: usize, of: usize) -> String {
        let n = self.below(most + 1);
        (0..n)
            .map(|_| {
                let widest = self.below(of) + 1;
                format!("Word{}", self.below(widest))
            })
            .collect::<Vec<_>>()
            .join(if n.is_multiple_of(2) { " " } else { ", " })
    }
}

/// `(body, score bits)` of every document that scores, best first, each score
/// a sum over every field and every place of the question.
fn as_written(texts: &Texts, question: &str) -> Vec<(Vec<u8>, u64)> {
    let tokens = analyse(question);
    let read: Vec<(&Vec<u8>, Vec<Read>)> = texts
        .iter()
        .map(|(body, fields)| {
            let fields = fields.iter().map(|t| {
                let (freqs, len) = term_freqs(t);
                (freqs.into_iter().collect(), len)
            });
            (body, fields.collect())
        })
        .collect();
    let docs = read.len() as u64;
    let mut scores = vec![0.0f64; read.len()];
    for f in 0..FIELDS.len() {
        let with = read.iter().filter(|(_, fields)| fields[f].1 > 0).count() as u64;
        let sum: u64 = read.iter().map(|(_, fields)| u64::from(fields[f].1)).sum();
        let avgdl = if with == 0 { 0.0 } else { sum as f64 / with as f64 };
        for token in &tokens {
            let df = read.iter().filter(|(_, fields)| fields[f].0.contains_key(token)).count() as u64;
            for (score, (_, fields)) in scores.iter_mut().zip(&read) {
                if let Some(tf) = fields[f].0.get(token) {
                    *score += idf(docs, df) * tf_factor(*tf, fields[f].1, avgdl, K1, B);
                }
            }
        }
    }
    let mut ranked: Vec<(Vec<u8>, f64)> = read
        .iter()
        .zip(scores)
        .filter(|(_, score)| *score > 0.0)
        .map(|((body, _), score)| ((*body).clone(), score))
        .collect();
    ranked.sort_by(|a, b| b.1.total_cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
    ranked.into_iter().map(|(body, score)| (body, score.to_bits())).collect()
}

fn ranked(idx: &TermIndex, question: &str, k: Option<usize>) -> Vec<(Vec<u8>, u64)> {
    idx.query_top(question, k).into_iter().map(|h| (h.body, h.score.to_bits())).collect()
}

#[test]
fn random_questions_are_ranked_as_the_sum_over_every_place_of_theirs() {
    let mut rng = Rng(20_260);
    let (mut asked, mut repeated, mut scored) = (0, 0, 0);
    for _ in 0..6 {
        let mut texts: Texts = (0..60u64)
            .map(|i| (i.to_be_bytes().to_vec(), [rng.text(6, 40), rng.text(40, 40)]))
            .collect();
        let (store, mut idx) = index_of(&texts);
        for round in 0..5 {
            for _ in 0..12 {
                let most = [3, 12, 120][rng.below(3)];
                let question = rng.text(most, 50);
                let want = as_written(&texts, &question);
                let words = analyse(&question);
                let different: std::collections::BTreeSet<_> = words.iter().collect();
                asked += 1;
                repeated += usize::from(different.len() < words.len());
                scored += want.len();
                for k in [None, Some(0), Some(1), Some(7), Some(want.len()), Some(want.len() + 1)] {
                    let most = k.unwrap_or(usize::MAX);
                    assert!(
                        ranked(&idx, &question, k)[..] == want[..want.len().min(most)],
                        "round {round}, k {k:?}: the ranking is not the sum over the question as written: `{question}`"
                    );
                }
            }
            // Documents written again, let go of and new ones, over the index.
            let mut changes = BTreeMap::new();
            for _ in 0..8 {
                let body = (rng.below(70) as u64).to_be_bytes().to_vec();
                if rng.below(3) == 0 {
                    texts.remove(&body);
                    changes.insert(body, DocChange { fields: Vec::new(), whole: false, gone: true });
                } else {
                    let fields = [rng.text(6, 40), rng.text(40, 40)];
                    let read = fields.iter().enumerate().map(|(f, t)| (f as u16, Some(FieldContent::of(t))));
                    changes.insert(body.clone(), DocChange { fields: read.collect(), whole: true, gone: false });
                    texts.insert(body, fields);
                }
            }
            idx = idx.with_changes(&changes, store.now_ts()).expect("a few changes are laid over it");
        }
    }
    assert!(repeated > asked / 4 && scored > asked, "{asked} questions, {repeated} repeating a word, {scored} scores");
}

/// The most a search says it holds.
fn held(idx: &TermIndex, question: &str, k: Option<usize>) -> u64 {
    let mut most = 0u64;
    let mut hears = |bytes: u64| {
        most = most.max(bytes);
        Ok::<(), ()>(())
    };
    idx.query_held(question, k, &mut Pace::new(&mut hears)).expect("nothing ends it");
    most
}

fn words(n: usize) -> String {
    (0..n).map(|i| format!("w{i}")).collect::<Vec<_>>().join(" ")
}

#[test]
fn a_search_holds_a_place_for_each_different_word_and_nothing_for_a_document_it_passed() {
    const DOCS: u64 = 3_000;
    const WORDS: usize = 500;
    let texts: Texts = (0..DOCS).map(|i| (i.to_be_bytes().to_vec(), ["w0".into(), "w0 w1".into()])).collect();
    let (_store, idx) = index_of(&texts);
    let many = held(&idx, &words(WORDS), Some(1));
    // A number for each word, field and document would be 12 MB.
    assert!(
        many < 400 * WORDS as u64,
        "{DOCS} documents met by {WORDS} words, one hit kept: {many} bytes, so it holds something for each document"
    );
    let all = held(&idx, "w0", None);
    assert!(all > DOCS * 50, "every hit is kept, and {all} bytes are told for {DOCS} of them");
    let texts: Texts = BTreeMap::from([(vec![1], [words(WORDS), String::new()])]);
    let (_store, idx) = index_of(&texts);
    let different = held(&idx, &words(WORDS), Some(1));
    assert!(different > 200 * WORDS as u64, "{WORDS} words the document has: {different} bytes told");
    let repeated = held(&idx, &"w0 ".repeat(WORDS), Some(1));
    assert!(repeated * 3 < different, "one word {WORDS} times holds {repeated} bytes, {WORDS} words {different}");
}

#[test]
fn a_search_ends_at_the_telling_its_caller_answers_with_an_error() {
    let texts: Texts = (0..2_000u64).map(|i| (i.to_be_bytes().to_vec(), [words(10), words(10)])).collect();
    let (_store, idx) = index_of(&texts);
    let question = words(10);
    let run = |last: usize| {
        let mut told = 0;
        let mut hears = |_: u64| {
            told += 1;
            if told == last { Err("stopped") } else { Ok(()) }
        };
        let answer = idx.query_held(&question, Some(3), &mut Pace::new(&mut hears)).map(|hits| hits.len());
        (answer, told)
    };
    // 40,000 postings, counted and then walked.
    let (answer, whole) = run(usize::MAX);
    assert_eq!(answer, Ok(3));
    assert!(whole >= 80_000 / Pace::<()>::STEPS, "80,000 postings and only {whole} tellings");
    for last in [1, whole / 4, whole / 2, whole - 1] {
        assert_eq!(run(last), (Err("stopped"), last), "of {whole} tellings, stopped at {last}");
    }
}

#[test]
fn a_search_tells_the_postings_of_removed_documents_it_passes() {
    let texts: Texts = (0..2_000u64).map(|i| (i.to_be_bytes().to_vec(), [words(10), words(10)])).collect();
    let (store, idx) = index_of(&texts);
    let gone = || DocChange { fields: Vec::new(), whole: false, gone: true };
    // Every document but the last, whose postings stand past all the others'.
    let last = 1_999u64.to_be_bytes().to_vec();
    let most: BTreeMap<_, _> = texts.keys().filter(|body| **body != last).map(|body| (body.clone(), gone())).collect();
    let all: BTreeMap<_, _> = texts.keys().map(|body| (body.clone(), gone())).collect();
    // 40,000 postings: counted, and walked again where a document stands.
    for (changes, hits, passed) in [(most, 1, 80_000), (all, 0, 40_000)] {
        let idx = idx.with_changes(&changes, store.now_ts()).expect("the removals are laid over it");
        let mut told = 0usize;
        let mut hears = |_: u64| {
            told += 1;
            Ok::<(), ()>(())
        };
        let found = idx.query_held(&words(10), None, &mut Pace::new(&mut hears)).expect("nothing ends it");
        assert_eq!(found.len(), hits);
        // A word's removed postings are passed in one run, of 2,000 here.
        assert!(told >= passed / 4_000, "{passed} postings of removed documents passed and only {told} tellings");
    }
}
