//! A FOLDER'S FILES ARE READ AS IF THEY WERE MADE TO DO HARM. Each of these is a
//! made-up model with one thing wrong; each is refused by a reason, and none
//! makes the reader panic or take memory by a figure that stands in it.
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

/// The weights with their head changed, and as many bytes of numbers.
fn with_head(change: impl Fn(String) -> String) -> Vec<u8> {
    let w = PLAIN.weights();
    let n = u64::from_le_bytes(w[..8].try_into().expect("eight")) as usize;
    let head = change(String::from_utf8(w[8..8 + n].to_vec()).expect("text"));
    let mut out = (head.len() as u64).to_le_bytes().to_vec();
    out.extend_from_slice(head.as_bytes());
    out.extend_from_slice(&w[8 + n..]);
    out
}

#[test]
fn the_model_itself_is_taken() {
    Model::of(None, files(), None).expect("the made-up model");
}

#[test]
fn a_weights_file_with_one_thing_wrong_is_refused() {
    let whole = PLAIN.weights();
    let mut long_head = whole.clone();
    long_head[..8].copy_from_slice(&u64::MAX.to_le_bytes());
    let mut more = whole.clone();
    more.push(0);
    for (what, weights, says) in [
        ("an empty file", Vec::new(), "too short"),
        ("a head past the file", long_head, "its head is"),
        ("a file cut short", whole[..whole.len() - 1].to_vec(), "names"),
        ("a file with a byte more", more, "names"),
        ("a head that is no JSON", with_head(|h| h.replace(':', ";")), "cannot be read"),
        ("another shape", with_head(|h| h.replacen("[16]", "[17]", 1)), "is due"),
        ("a shape past all numbers", with_head(|h| h.replacen("[48, 16]", "[18446744073709551615, 16]", 1)), "is due"),
        ("numbers of another kind", with_head(|h| h.replacen("BF16", "I64", 1)), "are read"),
        ("a stretch that overlaps", with_head(|h| h.replacen("\"data_offsets\": [0,", "\"data_offsets\": [2,", 1)), "a hole or an overlap"),
        ("a layer's name twice", with_head(|h| h.replace("layers.4.mlp.Wo", "layers.9.mlp.Wo")), "has no `layers.4.mlp.Wo.weight`"),
    ] {
        let said = refusal(what, Files { weights, ..files() });
        assert!(said.contains(says), "{what} is refused for another reason: {said}");
    }
}

#[test]
fn measures_past_what_is_taken_are_refused_before_a_weight_is_looked_at() {
    for (from, to, says) in [
        ("modernbert", "recurrent", "of the architecture `recurrent`"),
        ("\"hidden_size\": 16", "\"hidden_size\": 8192", "`hidden_size` is 8192"),
        ("\"hidden_size\": 16", "\"hidden_size\": 18", "cannot be divided"),
        ("\"num_hidden_layers\": 5", "\"num_hidden_layers\": 100000", "`num_hidden_layers` is 100000"),
        ("\"num_attention_heads\": 2", "\"num_attention_heads\": 0", "`num_attention_heads` is 0"),
        ("\"global_rope_theta\": 400", "\"global_rope_theta\": -1", "`global_rope_theta` is -1"),
        ("\"gelu\"", "\"tanh\"", "is `tanh`"),
        ("[8]", "[17]", "lengths they do not have"),
        ("\"norm_eps\": 1e-5", "\"norm_eps\": 1e-5, \"mlp_bias\": true", "adds a bias"),
    ] {
        let config = PLAIN.config();
        assert!(config.contains(from), "{from}");
        // No weights at all: whatever says this has not come to them.
        let said = refusal(to, Files { config: config.replace(from, to).into_bytes(), weights: Vec::new(), ..files() });
        assert!(said.contains(says), "{to} is refused for another reason: {said}");
    }
}

#[test]
fn a_word_list_with_one_thing_wrong_is_refused() {
    for (what, from, to, says) in [
        ("a number twice", "\"th\": 256", "\"th\": 257", "have the number 257"),
        ("a number past the table", "\"th\": 256", "\"th\": 9999", "has the number 9999"),
        ("a byte without its word", "\"A\": 65, ", "", "no word for the byte 65"),
        ("a pair that makes no word", "\"t h\"", "\"t q\"", "is not two words that make a third"),
        ("a pair twice", "\"th e\"", "\"t h\"", "stands in the word list twice"),
        ("another way to make words", "\"BPE\"", "\"Unigram\"", "made by `Unigram`"),
        ("another normal form", "\"NFC\"", "\"Lowercase\"", "by `Lowercase` first"),
        ("another rule to split by", "\"use_regex\": true", "\"use_regex\": false", "a rule that is not known here"),
        ("a mark without a number", "\"[B]\": {", "\"[X]\": {", "are not among those"),
    ] {
        let words = PLAIN.words();
        assert!(words.contains(from), "{from}");
        let said = refusal(what, Files { words: words.replacen(from, to, 1).into_bytes(), ..files() });
        assert!(said.contains(says), "{what} is refused for another reason: {said}");
    }
}

#[test]
fn a_model_of_somebodys_own_says_how_its_vector_is_taken() {
    let said = refusal("a model without its pooling", Files { pooling: None, ..files() });
    assert!(said.contains("1_Pooling/config.json"), "{said}");
    let both = PLAIN.pooling().replace("false", "true");
    let said = refusal("two ways at once", Files { pooling: Some(both.into_bytes()), ..files() });
    assert!(said.contains("not computed here"), "{said}");
}
