//! WHAT A FILE SAYS IS COUNTED AS IT IS READ, and what would give a vector that
//! looks right and is another is refused: a name twice, an added word that takes
//! the blanks beside it along, layers that look otherwise than they are computed,
//! a vector of nothing.
#[path = "support/tiny.rs"]
mod tiny;

use engram_embed::{Files, Model};
use tiny::PLAIN;

fn files() -> Files {
    Files {
        config: PLAIN.config().into_bytes(),
        words: PLAIN.words().into_bytes(),
        weights: PLAIN.weights(),
        pooling: Some(PLAIN.pooling().into_bytes()),
    }
}

fn refusal(what: &str, files: Files) -> String {
    match Model::of(None, files, None) {
        Ok(_) => panic!("{what} was taken for a model"),
        Err(e) => e.0,
    }
}

fn words(from: &str, to: &str) -> Files {
    let words = PLAIN.words();
    assert!(words.contains(from), "{from}");
    Files { words: words.replacen(from, to, 1).into_bytes(), ..files() }
}

#[test]
fn a_list_or_a_table_that_does_not_end_is_left_where_its_bound_is() {
    // Past each bound the file goes on with what is no JSON: whoever reads that
    // has read on.
    let pairs = format!("\"merges\": [{}!", "\"\",".repeat((1 << 21) + 1));
    let vocab: String = (0..=1 << 20).map(|i| format!("\"w{i}\":{i},")).collect();
    let added = "{\"id\": 1, \"content\": \"x\", \"special\": true},".repeat(4097);
    for (what, files, says) in [
        ("pairs without end", words("\"merges\": [", &pairs), "past the 2097152"),
        ("words without end", words("\"vocab\": {", &format!("\"vocab\": {{{vocab}!")), "past the 1048576"),
        ("added words without end", words("\"added_tokens\": [", &format!("\"added_tokens\": [{added}!")), "past the 4096"),
    ] {
        let said = refusal(what, files);
        assert!(said.contains(says), "{what} were read on: {said}");
    }
}

#[test]
fn a_name_that_stands_twice_is_refused() {
    let said = refusal("a word twice", words("\"th\": 256", "\"th\": 256, \"th\": 300"));
    assert!(said.contains("a name stands in a table twice"), "a doubled word is refused for another reason: {said}");

    let whole = PLAIN.weights();
    let n = u64::from_le_bytes(whole[..8].try_into().expect("eight")) as usize;
    let head = String::from_utf8(whole[8..8 + n].to_vec()).expect("text");
    let first = head.find("\"final_norm.weight\"").expect("it is there");
    let entry = &head[first..first + head[first..].find('}').expect("its end") + 1];
    let head = head.replacen(entry, &format!("{entry}, {entry}"), 1);
    let mut weights = (head.len() as u64).to_le_bytes().to_vec();
    weights.extend_from_slice(head.as_bytes());
    weights.extend_from_slice(&whole[8 + n..]);
    let said = refusal("a tensor twice", Files { weights, ..files() });
    assert!(said.contains("a name stands in a table twice"), "a doubled tensor is refused for another reason: {said}");
}

#[test]
fn what_is_not_computed_here_is_refused_and_not_left_out() {
    let said = refusal("an added word that takes blanks along", words("\"special\": false", "\"special\": false, \"lstrip\": true"));
    assert!(said.contains("more than itself"), "{said}");
    let layers = |all: &str| {
        let config = PLAIN.config().replacen("\"norm_eps\"", &format!("\"layer_types\": [{all}], \"norm_eps\""), 1);
        Model::of(None, Files { config: config.into_bytes(), ..files() }, None)
    };
    let (whole, near) = ("\"full_attention\"", "\"sliding_attention\"");
    layers(&[whole, near, near, whole, near].join(", ")).expect("the layers it is computed with");
    for other in [[near, near, near, whole, near].join(", "), [whole, near, near, whole].join(", ")] {
        let said = layers(&other).map(drop).expect_err("a model whose layers look otherwise was taken");
        assert!(said.0.contains("layer_types"), "{said}");
    }
}

/// Weights of nothing give a vector of nothing, which is near to every other.
#[test]
fn a_model_that_makes_nothing_of_a_text_fails_its_check() {
    let mut weights = PLAIN.weights();
    let n = u64::from_le_bytes(weights[..8].try_into().expect("eight")) as usize;
    weights[8 + n..].fill(0);
    let config = PLAIN.config().replace("400,", "4000,").into_bytes();
    let m = Model::of(None, Files { config, weights, ..files() }, None).expect("its files are in order");
    let said = m.check().expect_err("a model that gives a vector of nothing passed");
    assert!(said.0.contains("gives no vector"), "{said}");
}
