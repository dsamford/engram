//! `engram_store::fulltext::query` against `data/fulltext-questions.tsv`: what each question asks by the
//! grammar of Lucene's classic parser, in the notation Lucene prints a query in. And: no text brings the reader down, whatever stands in it; one it refuses is refused at a place, and
//! told nothing of; it ends when its caller ends it.

use std::fmt::Write;

use engram_store::fulltext::query::{Asked, DEPTH_MAX, Leaf, Occur, Sign, Unread, What, has_signs, plain, read};
use engram_store::term::Pace;
use engram_store::text::analyse;

const TABLE: &str = include_str!("data/fulltext-questions.tsv");

fn asked(text: &str) -> Result<Option<Asked>, Unread<()>> {
    read(text, None, &mut Pace::new(&mut |_| Ok(())))
}

/// `leaf` in one field, in Lucene's notation. Words are the caller's: in every field they are printed word by word.
fn in_field(field: &str, leaf: &Leaf) -> String {
    match leaf {
        Leaf::Words(text) => analyse(text).iter().map(|w| format!("{field}:{w}")).collect::<Vec<_>>().join(" "),
        Leaf::Phrase { text, slop } => {
            let slop = if *slop == 0 { String::new() } else { format!("~{slop}") };
            format!("{field}:\"{}\"{slop}", analyse(text).join(" "))
        }
        Leaf::Prefix(p) => format!("{field}:{p}*"),
        Leaf::Shape(signs) => {
            let signs = signs.iter().map(|s| match s {
                Sign::Any => '?',
                Sign::Many => '*',
                Sign::One(c) => *c,
            });
            format!("{field}:{}", signs.collect::<String>())
        }
        Leaf::Near { word, edits } => format!("{field}:{word}~{edits}"),
        Leaf::Between { from, to, with_from, with_to } => {
            let end = |e: &Option<String>| e.clone().unwrap_or_else(|| "*".into());
            let (open, close) = (if *with_from { '[' } else { '{' }, if *with_to { ']' } else { '}' });
            format!("{field}:{open}{} TO {}{close}", end(from), end(to))
        }
    }
}

/// `a` in Lucene's notation, and whether it is a list of clauses, which stands in parentheses inside another.
fn shown(a: &Asked) -> (String, bool) {
    let (text, list) = match &a.what {
        What::Every => ("*:*".to_string(), false),
        What::Leaf { field: Some(f), leaf } => {
            (in_field(f, leaf), matches!(leaf, Leaf::Words(t) if analyse(t).len() > 1))
        }
        What::Leaf { field: None, leaf } => {
            let both = |leaf: &Leaf| format!("{} {}", in_field("title", leaf), in_field("body", leaf));
            match leaf {
                Leaf::Words(t) if analyse(t).len() > 1 => {
                    let each = analyse(t).into_iter().map(|w| format!("({})", both(&Leaf::Words(w))));
                    (each.collect::<Vec<_>>().join(" "), true)
                }
                leaf => (both(leaf), true),
            }
        }
        What::Group(clauses) => {
            let each = clauses.iter().map(|(occur, a)| {
                let mark = match occur {
                    Occur::Must => "+",
                    Occur::Should => "",
                    Occur::Not => "-",
                };
                match shown(a) {
                    (text, true) => format!("{mark}({text})"),
                    (text, false) => format!("{mark}{text}"),
                }
            });
            (each.collect::<Vec<_>>().join(" "), true)
        }
    };
    if a.boost == 1.0 { (text, list) } else { (format!("({text})^{:?}", a.boost), false) }
}

#[test]
fn each_question_of_the_table_asks_what_the_grammar_makes_of_it() {
    let mut wrong = String::new();
    let mut looked = 0;
    for line in TABLE.lines().filter(|l| !l.starts_with("# ")) {
        let (question, want) = line.split_once('\t').expect("a tab");
        let question = question.replace("<TAB>", "\t");
        let is = match asked(&question) {
            Ok(Some(a)) => shown(&a).0,
            Ok(None) => "NOTHING".into(),
            Err(_) => "REFUSED".into(),
        };
        // `**` is `*` once, a boost of a boost is their product, and a backslash is not kept.
        let same = match question.as_str() {
            "lat**" | "**" => is == want.replace("**", "*"),
            "(a^2)^3" => is == "(title:a body:a)^6.0",
            r"l\?t?" => is == "title:l?t? body:l?t?",
            r"\L?te" => is == "title:L?te body:L?te",
            _ => is == want,
        };
        if !same {
            writeln!(wrong, "`{question}`: read as {is}, by the grammar {want}").expect("a string");
        }
        looked += 1;
    }
    assert!(looked > 300, "the table has {looked} questions");
    assert!(wrong.is_empty(), "\n{wrong}");
}

/// A TEXT WITHOUT A SIGN ASKS FOR ITS WORDS, so it may go the road that knows no language; and one whose signs are all
/// escaped asks for the words that are left, which [`plain`] gives back for the same road.
#[test]
fn words_alone_are_words_alone_with_and_without_escapes() {
    for text in ["rust", "who wrote it", "a & b | c", "50% of it, or not", "don't a_b", "\u{130}stanbul", "x,AND,y", "a and b"] {
        assert!(!has_signs(text), "`{text}`");
        let read = asked(text).expect("read").expect("asks");
        assert_eq!(analyse(&plain(&read).expect("words")), analyse(text), "`{text}`");
    }
    for text in ["who wrote it?", "a AND b", "(a + b) - c: \"d\"", "http://example.org/a/b", "[1] {2} ^3 ~4 *5* !6", r"c:\temp", "NOT a && b || OR"] {
        assert!(has_signs(text), "`{text}`");
        let mut escaped = String::new();
        for word in text.split(' ') {
            for (i, c) in word.chars().enumerate() {
                if !c.is_alphanumeric() || (i == 0 && matches!(word, "AND" | "OR" | "NOT")) {
                    escaped.push('\\');
                }
                escaped.push(c);
            }
            escaped.push(' ');
        }
        let read = asked(&escaped).unwrap_or_else(|e| panic!("`{escaped}`: {e:?}")).expect("asks");
        assert_eq!(analyse(&plain(&read).expect("words")), analyse(text), "`{escaped}`");
    }
    for text in ["+a", "a AND b", "a^2", "title:a", "\"a b\"", "a*", "a NOT b", "*:*", "(a AND b) c", "a~"] {
        assert_eq!(asked(text).expect("read").as_ref().and_then(plain), None, "`{text}` asks for more than words");
    }
    // One word in quotes is that word, and words in parentheses are words.
    for (text, want) in [("\"rust\"", "rust"), ("(a b) c", "a b c"), ("a - b", "a b")] {
        assert_eq!(analyse(&asked(text).expect("read").as_ref().and_then(plain).expect("words")), analyse(want), "`{text}`");
    }
}

#[test]
fn a_refusal_names_the_place_and_nothing_of_the_text() {
    for (text, place) in [
        ("secret AND", 11),
        ("(secret", 1),
        ("secret)", 7),
        ("\u{e9}t\u{e9} \"secret", 5),
        ("secret^x", 8),
        ("secret /x/", 8),
        ("[secret]", 8),
        ("title:secret:x", 13),
        (r"secret \u00zz", 8),
        ("secret~1.5", 8),
    ] {
        match asked(text) {
            Err(Unread::Wrong { at, what }) => {
                assert_eq!(at, place, "`{text}`: {what}");
                assert!(!what.contains("secret") && !what.contains("title"), "`{text}`: {what}");
            }
            other => panic!("`{text}`: {other:?}"),
        }
    }
}

#[test]
fn parentheses_nest_to_their_bound_and_no_text_brings_the_reader_down() {
    let nested = |n: usize| format!("{}a{}", "(".repeat(n), ")".repeat(n));
    assert!(asked(&nested(DEPTH_MAX)).is_ok());
    assert!(matches!(asked(&nested(DEPTH_MAX + 1)), Err(Unread::Wrong { .. })));
    assert!(matches!(asked(&"(".repeat(1_000_000)), Err(Unread::Wrong { .. })));

    // Every text of up to four of these, and longer ones drawn from them.
    let signs = [
        "a", " ", "+", "-", "!", "(", ")", ":", "^", "2", "\"", "~", "*", "?", "\\", "/", "[", "]", "{", "}", "AND", "OR", "NOT",
        "TO", "&&", "||", "\u{e9}", "\u{3000}", "u00e9", ".", "\\ud83d", "\u{1f600}",
    ];
    let mut texts = 0u32;
    let mut each = |text: &str| {
        texts += 1;
        if let Ok(Some(a)) = asked(text) {
            let _ = (shown(&a), plain(&a));
        }
    };
    for a in signs {
        for b in signs {
            for c in signs {
                each(&format!("{a}{b}{c}"));
            }
        }
    }
    let mut state = 0x9E37_79B9_7F4A_7C15_u64;
    for _ in 0..50_000 {
        let mut text = String::new();
        for _ in 0..(state % 24) + 1 {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            text.push_str(signs[(state >> 32) as usize % signs.len()]);
        }
        each(&text);
    }
    assert_eq!(texts, 82_768);
}

/// A long question tells what it holds as it is read, and ends where its caller ends it.
#[test]
fn a_long_question_is_told_of_and_ends_when_it_is_told_to() {
    let text = "+word ".repeat(100_000);
    let mut most = 0;
    let read_whole = read::<()>(&text, None, &mut Pace::new(&mut |held| {
        most = most.max(held);
        Ok(())
    }));
    assert!(read_whole.is_ok());
    let clause = std::mem::size_of::<(Occur, Asked)>() as u64;
    assert!(most > 100_000 * clause, "100,000 clauses of {clause} bytes were told as {most}");

    let mut told = 0;
    let ended = read(&text, None, &mut Pace::new(&mut |held| {
        told += 1;
        if held > 1 << 20 { Err("enough") } else { Ok(()) }
    }));
    assert_eq!(ended, Err(Unread::Ended("enough")));
    assert!(told > 10, "it was told {told} times on the way to its first MiB");
    // One that holds little is told of too, by its steps.
    let mut looks = 0;
    let _ = read(&"- ".repeat(100_000), None, &mut Pace::new(&mut |_| {
        looks += 1;
        if looks > 3 { Err(()) } else { Ok(()) }
    }));
    assert_eq!(looks, 4);
}

/// The number of words is held to its bound as they are read: what stands after the one too many is not looked at.
#[test]
fn one_word_too_many_ends_the_reading_where_it_stands() {
    let within = |text: &str, most: usize| read::<()>(text, Some(most), &mut Pace::new(&mut |_| Ok(())));
    for text in ["+a +b +c", "a* +b (c a*)^2", "+a +A +a +b +\"c b a\"", "title:a AND body:b NOT c", r"\+a \+b c"] {
        assert!(within(text, 3).is_ok(), "`{text}`");
        assert_eq!(within(text, 2), Err(Unread::TooManyWords), "`{text}`");
    }
    // The parenthesis that nothing closes is an error, and is not reached.
    assert_eq!(within("+a +b +c (", 2), Err(Unread::TooManyWords));
    assert!(matches!(within("+a +b +c (", 3), Err(Unread::Wrong { .. })));
}
