//! Porter's rules for the stem of an English word (M. F. Porter, 1980, "An algorithm for suffix stripping"), with the
//! two he changed later in his own program: `bli` for `abli`, and `logi`.
//!
//! A stem is what a word is looked up by, and no word: `relational` and `relate` are both `relat`. A word of one or two
//! letters is its own.

/// The stem of `word`, which is lowercase.
pub(super) fn stem(word: &str) -> String {
    let mut w: Vec<char> = word.chars().collect();
    if w.len() < 3 {
        return word.to_string();
    }
    plural(&mut w);
    past(&mut w);
    if w.ends_with(&['y']) && has_vowel(&w[..w.len() - 1]) {
        replace(&mut w, 1, "i");
    }
    longest(&mut w, &DOUBLE, 0);
    longest(&mut w, &SINGLE, 0);
    last_suffix(&mut w);
    last_letters(&mut w);
    w.into_iter().collect()
}

/// A suffix made of two, and the first of them, where at least one syllable stands before it.
const DOUBLE: [(&str, &str); 21] = [
    ("ational", "ate"),
    ("tional", "tion"),
    ("enci", "ence"),
    ("anci", "ance"),
    ("izer", "ize"),
    ("bli", "ble"),
    ("alli", "al"),
    ("entli", "ent"),
    ("eli", "e"),
    ("ousli", "ous"),
    ("ization", "ize"),
    ("ation", "ate"),
    ("ator", "ate"),
    ("alism", "al"),
    ("iveness", "ive"),
    ("fulness", "ful"),
    ("ousness", "ous"),
    ("aliti", "al"),
    ("iviti", "ive"),
    ("biliti", "ble"),
    ("logi", "log"),
];

const SINGLE: [(&str, &str); 7] =
    [("icate", "ic"), ("ative", ""), ("alize", "al"), ("iciti", "ic"), ("ical", "ic"), ("ful", ""), ("ness", "")];

/// Taken away where more than one syllable stands before it. `ion` too, after an `s` or a `t`.
const LAST: [&str; 18] = [
    "al", "ance", "ence", "er", "ic", "able", "ible", "ant", "ement", "ment", "ent", "ou", "ism", "ate", "iti", "ous", "ive",
    "ize",
];

fn is_vowel(c: char) -> bool {
    matches!(c, 'a' | 'e' | 'i' | 'o' | 'u')
}

/// Whether the letter at `at` is a consonant. A `y` is one at the beginning and after a vowel, another `y` that is a
/// vowel among them.
fn is_consonant(w: &[char], at: usize) -> bool {
    if w[at] != 'y' {
        return !is_vowel(w[at]);
    }
    // In a run of `y` every other one is.
    let earlier = w[..at].iter().rev().take_while(|c| **c == 'y').count();
    let first = at - earlier;
    let first_is = first == 0 || is_vowel(w[first - 1]);
    first_is == earlier.is_multiple_of(2)
}

/// [`is_consonant`] of each letter, in one pass.
fn consonants(w: &[char]) -> impl Iterator<Item = bool> + '_ {
    let mut before = false;
    w.iter().map(move |c| {
        before = if *c == 'y' { !before } else { !is_vowel(*c) };
        before
    })
}

fn has_vowel(w: &[char]) -> bool {
    consonants(w).any(|consonant| !consonant)
}

/// Porter's measure of `w`: how often a consonant follows a vowel.
fn measure(w: &[char]) -> usize {
    let mut after_a_vowel = false;
    let mut syllables = 0;
    for consonant in consonants(w) {
        syllables += usize::from(consonant && after_a_vowel);
        after_a_vowel = !consonant;
    }
    syllables
}

/// Whether `w` ends in a consonant twice.
fn ends_double(w: &[char]) -> bool {
    w.len() > 1 && w[w.len() - 1] == w[w.len() - 2] && is_consonant(w, w.len() - 1)
}

/// Whether `w` ends in a consonant, a vowel and a consonant that is none of `w`, `x` and `y`: `hop`, which had an `e`
/// in `hoping`.
fn ends_short(w: &[char]) -> bool {
    let n = w.len();
    n > 2 && is_consonant(w, n - 3) && !is_consonant(w, n - 2) && is_consonant(w, n - 1) && !matches!(w[n - 1], 'w' | 'x' | 'y')
}

/// What stands before `suffix`, if `w` ends in it.
fn before<'w>(w: &'w [char], suffix: &str) -> Option<&'w [char]> {
    let n = suffix.len();
    (w.len() >= n && w[w.len() - n..].iter().copied().eq(suffix.chars())).then(|| &w[..w.len() - n])
}

/// The last `n` letters made `with`.
fn replace(w: &mut Vec<char>, n: usize, with: &str) {
    w.truncate(w.len() - n);
    w.extend(with.chars());
}

/// The longest suffix of `rules` that `w` ends in, replaced where its measure before it is over `over`: another is not
/// looked for where it isn't.
fn longest(w: &mut Vec<char>, rules: &[(&str, &str)], over: usize) {
    let found = rules.iter().filter(|(suffix, _)| before(w, suffix).is_some()).max_by_key(|(suffix, _)| suffix.len());
    if let Some((suffix, with)) = found {
        if before(w, suffix).is_some_and(|stem| measure(stem) > over) {
            replace(w, suffix.len(), with);
        }
    }
}

/// `caresses`, `ponies`, `cats`.
fn plural(w: &mut Vec<char>) {
    if before(w, "sses").is_some() || before(w, "ies").is_some() {
        replace(w, 2, "");
    } else if before(w, "s").is_some_and(|stem| !stem.ends_with(&['s'])) {
        replace(w, 1, "");
    }
}

/// `agreed`, `plastered`, `motoring`.
fn past(w: &mut Vec<char>) {
    if let Some(stem) = before(w, "eed") {
        if measure(stem) > 0 {
            replace(w, 1, "");
        }
        return;
    }
    let Some(n) = ["ed", "ing"].iter().find(|s| before(w, s).is_some_and(has_vowel)).map(|s| s.len()) else {
        return;
    };
    replace(w, n, "");
    if ["at", "bl", "iz"].iter().any(|s| before(w, s).is_some()) {
        replace(w, 0, "e");
    } else if ends_double(w) {
        if !w.ends_with(&['l']) && !w.ends_with(&['s']) && !w.ends_with(&['z']) {
            replace(w, 1, "");
        }
    } else if measure(w) == 1 && ends_short(w) {
        replace(w, 0, "e");
    }
}

fn last_suffix(w: &mut Vec<char>) {
    let longest = LAST.iter().filter(|suffix| before(w, suffix).is_some()).max_by_key(|suffix| suffix.len());
    let ion = before(w, "ion").filter(|stem| stem.ends_with(&['s']) || stem.ends_with(&['t']));
    let suffix = longest.copied().or(ion.map(|_| "ion"));
    if let Some(suffix) = suffix {
        if before(w, suffix).is_some_and(|stem| measure(stem) > 1) {
            replace(w, suffix.len(), "");
        }
    }
}

/// An `e` at the end, and one of two `l`.
fn last_letters(w: &mut Vec<char>) {
    if let Some(stem) = before(w, "e") {
        let syllables = measure(stem);
        if syllables > 1 || (syllables == 1 && !ends_short(stem)) {
            replace(w, 1, "");
        }
    }
    if before(w, "l").is_some_and(|stem| stem.ends_with(&['l'])) && measure(w) > 1 {
        replace(w, 1, "");
    }
}
