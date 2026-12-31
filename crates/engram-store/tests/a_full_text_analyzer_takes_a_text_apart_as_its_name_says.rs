//! WHAT EACH ANALYZER MAKES OF A TEXT, word by word, a stop word's place among them; that the default is the one every
//! index had, step for step; and that no text is long to take apart but for its length.

use engram_store::fulltext::analyzers::{Analyzer, NAMES, STOP_WORDS, Step};
use engram_store::fulltext::query::{Asked, Leaf, What, read_by};
use engram_store::term::Pace;
use engram_store::text;

/// The words of `text`, with a `-` for the place of one passed over.
fn apart(by: Analyzer, text: &str) -> Vec<String> {
    by.steps(text)
        .filter_map(|step| match step {
            Step::Between => None,
            Step::Stopped => Some("-".to_string()),
            Step::Word(word) => Some(word),
        })
        .collect()
}

#[test]
fn each_analyzer_takes_a_text_apart_as_the_table_says() {
    use Analyzer::{English, Keyword, Plain, Simple, Standard, Stop, Whitespace};
    let table: &[(Analyzer, &str, &[&str])] = &[
        (Plain, "The dog's a_b 3.14 Route66", &["the", "dog", "s", "a", "b", "3", "14", "route66"]),
        (Standard, "The dog's a_b 3.14 Route66", &["-", "dog's", "a_b", "3.14", "route66"]),
        (English, "The dog's a_b 3.14 Route66", &["-", "dog", "a_b", "3.14", "route66"]),
        (Simple, "The dog's a_b 3.14 Route66", &["the", "dog", "s", "a", "b", "route"]),
        (Stop, "The dog's a_b 3.14 Route66", &["-", "dog", "s", "-", "b", "route"]),
        (Whitespace, "The dog's a_b 3.14 Route66", &["The", "dog's", "a_b", "3.14", "Route66"]),
        (Keyword, "The dog's a_b 3.14 Route66", &["The dog's a_b 3.14 Route66"]),
        // What joins two letters, two digits, or either.
        (Standard, "Don't U.S.A. 1,000;5 10:30 b:c x,y semi-final", &["don't", "u.s.a", "1,000;5", "10", "30", "b:c", "x", "y", "semi", "final"]),
        (Standard, "http://red.fox/7 'quoted' dogs' rock\u{2019}n", &["http", "red.fox", "7", "quoted", "dogs", "rock\u{2019}n"]),
        // `_` joins, and is no word alone.
        (Standard, "__ _x y__z x__ _", &["_x", "y__z", "x__"]),
        // A mark goes with its letter, one that is no letter itself too.
        (Standard, "cafe\u{301}s \u{301} \u{928}\u{92e}\u{938}\u{94d}\u{924}\u{947}", &["cafe\u{301}s", "\u{928}\u{92e}\u{938}\u{94d}\u{924}\u{947}"]),
        // A Chinese character and a letter of Hiragana are words, a run of Katakana is one.
        (Standard, "\u{6771}\u{4eac}\u{30bf}\u{30ef}\u{30fc}\u{3067}\u{3059}", &["\u{6771}", "\u{4eac}", "\u{30bf}\u{30ef}\u{30fc}", "\u{3067}", "\u{3059}"]),
        (Standard, "x\u{b2} \u{bd}", &["x"]),
        // The end of a possessive, in its three writings, before the stop words are looked at.
        (English, "It's a FOX\u{2019}S and dogs\u{ff07}s don't", &["-", "-", "fox", "-", "dog", "don't"]),
        // A space that joins two words parts none.
        (Whitespace, " Late,\tPARCEL\u{a0}x\n", &["Late,", "PARCEL\u{a0}x"]),
        // Each letter lowercased by itself: a sigma at a word's end is looked up by its beginning too.
        (Simple, "\u{39f}\u{3a3}", &["\u{3bf}\u{3c3}"]),
    ];
    for (by, text, words) in table {
        assert_eq!(apart(*by, text), *words, "`{text}` by {}", by.name());
    }
    for named in NAMES {
        assert!(apart(named.analyzer, "").is_empty(), "{} finds a word in no text", named.name);
        assert_eq!(named.analyzer.finds_a_word("the"), !named.analyzer.stop_words().contains(&"the"), "{}", named.name);
    }
}

#[test]
fn a_word_is_cut_to_its_stem_by_porters_rules() {
    // The examples of Porter's own paper, a word and its stem, taken through all his steps, and some beside them.
    let pairs = "caresses caress ponies poni ties ti cats cat feed feed agreed agre plastered plaster bled bled motoring motor \
        sing sing conflated conflat troubled troubl sized size hopping hop tanned tan falling fall hissing hiss fizzed fizz \
        failing fail filing file happy happi sky sky relational relat conditional condit rational ration digitizer digit \
        operator oper feudalism feudal decisiveness decis hopefulness hope callousness callous triplicate triplic \
        formative form formalize formal electrical electr hopeful hope goodness good revival reviv allowance allow \
        inference infer airliner airlin gyroscopic gyroscop adjustable adjust defensible defens irritant irrit \
        replacement replac adjustment adjust dependent depend adoption adopt communism commun activate activ \
        homologous homolog effective effect bowdlerize bowdler probate probat rate rate cease ceas controlling control \
        roll roll generalizations gener oscillators oscil runs run flies fli dying dy news new archaeology archaeolog \
        possibly possibl syzygy syzygi";
    let pairs: Vec<&str> = pairs.split_whitespace().collect();
    for pair in pairs.chunks(2) {
        assert_eq!(apart(Analyzer::English, pair[0]), [pair[1]], "the stem of `{}`", pair[0]);
    }
    assert_eq!(Analyzer::English.term_freqs("the runs, running to run"), (vec![("run".to_string(), 3)], 3));
}

/// THE DEFAULT IS WHAT EVERY INDEX HAD: the same words, and the same steps, by which a search is told of and stopped.
#[test]
fn the_default_is_the_analyzer_of_an_index_that_names_none() {
    assert_eq!(Analyzer::default(), Analyzer::Plain);
    for text in ["", " ", "a", "a b", "  A..b_c ", "\u{130}stanbul don't", "x\u{b2} 3,5", "\u{39f}\u{3a3} \u{6771}\u{4eac}!"] {
        assert_eq!(apart(Analyzer::Plain, text), text::analyse(text), "`{text}`");
        assert_eq!(Analyzer::Plain.steps(text).count(), text::pieces(text).count(), "the steps of `{text}`");
        assert_eq!(Analyzer::Plain.steps_of_words(text).count(), text::pieces(text).count(), "the steps of `{text}`");
        assert_eq!(Analyzer::Plain.term_freqs(text), text::term_freqs(text), "`{text}`");
    }
}

#[test]
fn a_name_is_one_analyzers_and_what_is_none_is_none() {
    assert!(NAMES.windows(2).all(|n| n[0].name < n[1].name), "the names are out of order");
    assert!(STOP_WORDS.windows(2).all(|w| w[0] < w[1]), "the stop words are out of order, and are looked for by halves");
    for named in NAMES {
        assert_eq!(Analyzer::named(named.name), Some(named.analyzer));
        assert_eq!(Analyzer::named(named.analyzer.name()), Some(named.analyzer), "{} is not found by its own name", named.name);
        assert!(!named.says.contains('\n'), "{}", named.says);
    }
    for name in ["", "English", "french", "standard-folding", "standard "] {
        assert_eq!(Analyzer::named(name), None, "`{name}`");
    }
}

/// A question is read by the words its analyzer makes: one of stop words alone is not there, and `Lat*` is as it is
/// written where words are.
#[test]
fn a_question_is_read_by_its_analyzers_words() {
    let read = |by, text: &str| {
        read_by::<()>(by, text, Some(3), &mut Pace::new(&mut |_| Ok(()))).unwrap_or_else(|e| panic!("`{text}`: {e:?}"))
    };
    let leaf = |asked: Option<Asked>| match asked.map(|a| a.what) {
        Some(What::Leaf { leaf, .. }) => leaf,
        other => panic!("no leaf: {other:?}"),
    };
    assert_eq!(read(Analyzer::English, "\"to be\""), None, "stop words alone are asked for");
    assert_eq!(leaf(read(Analyzer::English, "\"the fox\"")), Leaf::Words("the fox".into()), "one word is no phrase");
    assert_eq!(read(Analyzer::English, "the"), None, "a stop word is asked for");
    assert_eq!(leaf(read(Analyzer::Keyword, "\"red fox\"")), Leaf::Words("red fox".into()), "a whole text is a phrase");
    assert_eq!(leaf(read(Analyzer::Whitespace, "Lat*")), Leaf::Prefix("Lat".into()), "a beginning is lowercased where words are not");
    assert_eq!(leaf(read(Analyzer::Standard, "Lat*")), Leaf::Prefix("lat".into()));
    // Three different words are let, and those passed over are none.
    assert!(read(Analyzer::English, "(run runs running the of and red fox)").is_some());
}

/// One pass, whatever stands in the text: read again from each place, these would take hours.
#[test]
fn a_long_run_of_one_sign_is_read_once() {
    for text in ["_".repeat(1_000_000), "y".repeat(1_000_000), "a.".repeat(500_000), "\u{301}".repeat(500_000), "a'".repeat(500_000)] {
        for named in NAMES {
            let words = named.analyzer.steps(&text).filter(|s| matches!(s, Step::Word(_))).count();
            assert!(words <= 500_000, "{words} words by {}", named.name);
        }
    }
}
