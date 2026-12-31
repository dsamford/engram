//! A TEXT IS SPLIT AND JOINED AS THE WORD LIST SAYS, and a mark somebody wrote is
//! text.
#[path = "support/tiny.rs"]
mod tiny;

use engram_embed::Tokens;
use engram_embed::tokenizer::Tokenizer;
use tiny::{ADDED, BEGIN, END, PLAIN};

/// The words of `text` as texts, by the made-up list.
fn cut(words: &str, text: &str) -> Vec<String> {
    let t = Tokenizer::of(words.as_bytes(), 1000).unwrap_or_else(|e| panic!("the word list is refused: {e}"));
    let Tokens::All(ids) = t.cut(text, 10_000) else { panic!("too long") };
    assert_eq!((ids.first(), ids.last()), (Some(&BEGIN), Some(&END)), "a text is not between its marks");
    let made = ["th", "the", "an", "and", " the", "re", "in", "ing", "  "];
    ids[1..ids.len() - 1]
        .iter()
        .map(|id| match *id {
            b if b < 256 => format!("{:?}", char::from(b as u8)),
            i if i == ADDED.1 => "ADDED".to_string(),
            i => format!("{:?}", made.get(i as usize - 256).expect("a word of the list")),
        })
        .collect()
}

#[test]
fn a_text_is_split_first_and_joined_within_its_pieces() {
    let words = PLAIN.words();
    for (text, due) in [
        ("", vec![]),
        ("the", vec!["\"the\""]),
        ("and the", vec!["\"and\"", "\" the\""]),
        // The pair that comes first in the list, not the longest word.
        ("thing", vec!["\"th\"", "\"ing\""]),
        // A run of spaces goes with nothing but its last, which goes with the word.
        ("the   the", vec!["\"the\"", "\"  \"", "\" the\""]),
        // An added word is found before the text is split, the longest first.
        ("a      the", vec!["'a'", "ADDED", "\"the\""]),
        // Composed before it is cut: one letter of two bytes.
        ("e\u{301}", vec!["'Ã'", "'©'"]),
        // A mark that somebody wrote is text.
        ("[B]", vec!["'['", "'B'", "']'"]),
        ("it's 42a", vec!["'i'", "'t'", "'\\''", "'s'", "' '", "'4'", "'2'", "'a'"]),
    ] {
        assert_eq!(cut(&words, text), due, "{text:?} is cut otherwise");
    }
}

/// `words` without a word for the bytes the made-up list writes as `without`.
fn lacking(words: &str, without: &[(char, u32)]) -> String {
    without.iter().fold(words.to_string(), |w, (c, b)| {
        let entry = format!("\"{c}\": {b}, ");
        assert!(w.contains(&entry), "the list has no {entry}");
        w.replace(&entry, "")
    })
}

/// Real lists have no word for some bytes: control characters, and the first
/// byte of the planes from 4 up. Such a byte is left out, what was beside it is
/// joined, and nothing is said to stand for it.
#[test]
fn a_byte_without_a_word_is_left_out_and_its_neighbours_are_joined() {
    let words = PLAIN.words();
    let few = lacking(&words, &[('\u{100}', 0), ('\u{10b}', 11), ('\u{11f}', 31), ('\u{f1}', 0xf1)]);
    for (text, due) in [
        ("\0", vec![]),
        ("the\0the", vec!["\"the\"", "\"the\""]),
        // White space on both sides of it: two spaces, which are one word.
        ("a \u{b} ", vec!["'a'", "\"  \""]),
        ("a\u{1f}b", vec!["'a'", "'b'"]),
        ("\u{40000}", vec!["'\\u{80}'"; 3]),
        ("a \u{40000} the", vec!["'a'", "' '", "'\\u{80}'", "'\\u{80}'", "'\\u{80}'", "\" the\""]),
    ] {
        assert_eq!(cut(&few, text), due, "{text:?} is cut otherwise by a list without a word for each byte");
    }
    let said = few.replace("\"type\": \"BPE\"", "\"type\": \"BPE\", \"byte_fallback\": true");
    assert_ne!(said, few);
    assert!(Tokenizer::of(said.as_bytes(), 1000).is_err(), "a list that has something stand for such a byte was taken");
}

/// A list may say that a piece that is a word is taken whole, before anything is
/// joined; and that an added word stands only by itself.
#[test]
fn a_whole_word_goes_first_and_an_added_one_may_have_to_stand_alone() {
    let words = PLAIN.words().replace("\"th\": 256", "\"hing\": 270, \"th\": 256");
    let whole = words.replace("\"type\": \"BPE\"", "\"type\": \"BPE\", \"ignore_merges\": true");
    let ids = |w: &str| match Tokenizer::of(w.as_bytes(), 1000).expect("the word list").cut("hing", 10) {
        Tokens::All(ids) => ids[1..ids.len() - 1].to_vec(),
        Tokens::TooMany => panic!("too long"),
    };
    assert_eq!(ids(&words), [u32::from(b'h'), 263], "a word no pair makes was found");
    assert_eq!(ids(&whole), [270], "a whole word was not taken first");

    let alone = PLAIN.words().replace("\"special\": false", "\"special\": false, \"single_word\": true");
    for (text, due) in [
        (".      .", vec!["'.'", "ADDED", "'.'"]),
        ("      ", vec!["ADDED"]),
        ("a      .", vec!["'a'", "\"  \"", "\"  \"", "' '", "' '", "'.'"]),
        (".      the", vec!["'.'", "\"  \"", "\"  \"", "' '", "\" the\""]),
    ] {
        assert_eq!(cut(&alone, text), due, "{text:?} is cut otherwise where an added word stands alone");
    }
}

#[test]
fn a_text_longer_than_it_may_be_is_told_without_being_cut_whole() {
    let t = Tokenizer::of(PLAIN.words().as_bytes(), 1000).expect("the word list");
    assert_eq!(t.cut("x y z", 6), Tokens::TooMany, "a text of seven words was taken for six");
    assert!(matches!(t.cut("x y z", 7), Tokens::All(ids) if ids.len() == 7));
}

/// Where a text is split, by each of the two rules. What is due is what the
/// patterns they stand for match, one match after another.
#[test]
fn a_text_is_split_where_the_pattern_of_its_rule_matches() {
    let runs = PLAIN.words();
    let cases = runs.replace(
        "{\"type\": \"ByteLevel\", \"add_prefix_space\": false, \"trim_offsets\": true, \"use_regex\": true}",
        &format!(
            "{{\"type\": \"Sequence\", \"pretokenizers\": [{{\"type\": \"Split\", \"pattern\": {{\"Regex\": \"{}\"}}, \"behavior\": \"Isolated\", \
             \"invert\": false}}, {{\"type\": \"ByteLevel\", \"add_prefix_space\": false, \"trim_offsets\": true, \"use_regex\": false}}]}}",
            CASES.replace('\\', "\\\\")
        ),
    );
    let of = |words: &str| Tokenizer::of(words.as_bytes(), 1000).unwrap_or_else(|e| panic!("the word list is refused: {e}"));
    for (text, due) in [
        ("Rar's  a 1a\n\n a", vec!["Rar", "'s", " ", " a", " 1", "a", "\n\n", " a"]),
        ("Mr. (SAS) don'T   ", vec!["Mr", ".", " (", "SAS", ")", " don", "'", "T", "   "]),
        ("a\u{a0} \u{301}a", vec!["a", "\u{a0}", " \u{301}", "a"]),
        ("  \t\n", vec!["  \t\n"]),
        ("TESTS42\u{b2}lead", vec!["TESTS", "42\u{b2}", "lead"]),
    ] {
        assert_eq!(of(&runs).pieces(text).collect::<Vec<_>>(), due, "{text:?} is split otherwise, by runs");
    }
    for (text, due) in [
        ("parseLEDTeXt", vec!["parse", "LEDTe", "Xt"]),
        ("tEArs DON'T Dr's", vec!["t", "EArs", " DON'T", " Dr's"]),
        ("01901 9a", vec!["019", "01", " ", "9", "a"]),
        ("\n\n  \tx", vec!["\n\n", "  ", "\tx"]),
        ("a()\n/a", vec!["a", "()\n/", "a"]),
        ("e\u{301}T \u{6771}\u{4eac}A", vec!["e\u{301}", "T", " \u{6771}\u{4eac}", "A"]),
        ("a \n s", vec!["a", " \n", " s"]),
        ("X   x ", vec!["X", "  ", " x", " "]),
        ("'s 'S", vec!["'s", " '", "S"]),
        ("\u{301}\u{301} .Ta", vec!["\u{301}\u{301}", " .", "Ta"]),
    ] {
        assert_eq!(of(&cases).pieces(text).collect::<Vec<_>>(), due, "{text:?} is split otherwise, by cases");
    }
}

const CASES: &str = r"[^\r\n\p{L}\p{N}]?[\p{Lu}\p{Lt}\p{Lm}\p{Lo}\p{M}]*[\p{Ll}\p{Lm}\p{Lo}\p{M}]+(?i:'s|'t|'re|'ve|'m|'ll|'d)?|[^\r\n\p{L}\p{N}]?[\p{Lu}\p{Lt}\p{Lm}\p{Lo}\p{M}]+[\p{Ll}\p{Lm}\p{Lo}\p{M}]*(?i:'s|'t|'re|'ve|'m|'ll|'d)?|\p{N}{1,3}| ?[^\s\p{L}\p{N}]+[\r\n/]*|\s*[\r\n]+|\s+(?!\S)|\s+";
