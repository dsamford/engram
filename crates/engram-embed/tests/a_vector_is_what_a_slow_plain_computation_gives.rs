//! THE NUMBERS ARE RIGHT. A model made up on the spot is computed twice: by the
//! crate, in its lanes and with its own exponential, and by the description of the
//! architecture written out in 64 bits.
#[path = "support/tiny.rs"]
mod tiny;

use engram_embed::{Files, Model, Tokens};
use tiny::{PLAIN, Tiny};

fn files(t: &Tiny) -> Files {
    Files {
        config: t.config().into_bytes(),
        words: t.words().into_bytes(),
        weights: t.weights(),
        pooling: Some(t.pooling().into_bytes()),
    }
}

fn model(t: &Tiny, length: Option<usize>) -> Model {
    Model::of(None, files(t), length).unwrap_or_else(|e| panic!("the made-up model is refused: {e}"))
}

fn words(m: &Model, text: &str) -> Vec<u32> {
    match m.tokens(text, 400) {
        Tokens::All(t) => t,
        Tokens::TooMany => panic!("too long: {text}"),
    }
}

const TEXTS: [&str; 5] = ["", "a", "the king and the thing", "one  two\n\nthree 3.14 it's", "and the end of the long and winding thing is the beginning of the other thing"];

#[test]
fn every_kind_of_model_gives_what_the_plain_computation_gives() {
    let kinds = [
        PLAIN,
        Tiny { bends: "silu", first: false, kind: "F16", ..PLAIN },
        Tiny { width: 24, inner: 17, heads: 3, layers: 4, kind: "F32", seed: 11, ..PLAIN },
        Tiny { width: 64, inner: 40, heads: 2, layers: 2, first: false, seed: 13, ..PLAIN },
        Tiny { width: 8, inner: 8, heads: 4, layers: 1, seed: 17, ..PLAIN },
    ];
    for (k, t) in kinds.iter().enumerate() {
        let m = model(t, None);
        assert_eq!(m.length(), t.width);
        for text in TEXTS {
            let tokens = words(&m, text);
            let is = m.vector(&tokens, &|| false).expect("nobody stops it");
            let due = t.slow(&tokens, t.width);
            let far = is.iter().zip(&due).map(|(a, b)| (f64::from(*a) - b).abs()).fold(0.0, f64::max);
            assert!(is.len() == t.width && far < 2e-5, "model {k} is {far} away from the plain computation on {text:?}");
        }
    }
}

#[test]
fn a_vector_is_cut_only_to_a_length_the_model_names() {
    let m = model(&PLAIN, Some(PLAIN.width / 2));
    let tokens = words(&m, TEXTS[2]);
    let is = m.vector(&tokens, &|| false).expect("nobody stops it");
    assert_eq!((is.len(), m.length()), (PLAIN.width / 2, PLAIN.width / 2));
    assert!((is.iter().map(|x| x * x).sum::<f32>() - 1.0).abs() < 1e-5, "a cut vector is not of length 1");
    for (a, b) in is.iter().zip(PLAIN.slow(&tokens, PLAIN.width / 2)) {
        assert!((f64::from(*a) - b).abs() < 2e-5);
    }
    let refused = Model::of(None, files(&PLAIN), Some(5)).expect_err("5 is no length it names");
    assert!(refused.0.contains("may be cut to"), "a vector was cut to a length the model does not name: {refused}");
}

#[test]
fn a_text_gives_the_same_bits_each_time_and_with_others_before_it() {
    let m = model(&PLAIN, None);
    let tokens = words(&m, TEXTS[3]);
    let once = m.vector(&tokens, &|| false).expect("nobody stops it");
    m.vector(&words(&m, TEXTS[4]), &|| false).expect("nobody stops it");
    let again = m.vector(&tokens, &|| false).expect("nobody stops it");
    assert!(once.iter().zip(&again).all(|(a, b)| a.to_bits() == b.to_bits()));
}

#[test]
fn a_stop_is_heard_within_a_layer() {
    // Two of a layer's four weights are of more rows than one block: 72 and 80.
    let t = Tiny { width: 24, inner: 40, heads: 3, ..PLAIN };
    let m = model(&t, None);
    let tokens = words(&m, TEXTS[4]);
    let asked = std::cell::Cell::new(0);
    let all = {
        m.vector(&tokens, &|| {
            asked.set(asked.get() + 1);
            false
        })
        .expect("nobody stops it");
        asked.get()
    };
    assert_eq!(all, 6 * t.layers, "a stop is looked for {all} times in {} layers", t.layers);
    asked.set(0);
    let stopped = m.vector(&tokens, &|| {
        asked.set(asked.get() + 1);
        asked.get() == 3
    });
    assert_eq!((stopped, asked.get()), (Err(engram_embed::Stopped), 3), "a stop was not heard");
}

/// Both known models have their numbers in this build: eight vectors of 384,
/// each of length 1 and none like another.
#[test]
fn each_known_model_has_the_numbers_it_is_checked_by() {
    for k in &engram_embed::KNOWN {
        assert_eq!(k.check.len(), engram_embed::model::CHECKED.len() * 384, "{}: numbers are missing", k.name);
        let of: Vec<Vec<f32>> = k.check.chunks_exact(384).map(|v| v.iter().map(|b| f32::from_bits(*b)).collect()).collect();
        for (i, a) in of.iter().enumerate() {
            let size: f32 = a.iter().map(|x| x * x).sum();
            assert!((size - 1.0).abs() < 1e-5, "{}: vector {i} has not the length 1 but {size}", k.name);
            assert!(of[..i].iter().all(|b| b != a), "{}: vector {i} stands twice", k.name);
        }
    }
    assert_ne!(engram_embed::KNOWN[0].check, engram_embed::KNOWN[1].check, "both models have the numbers of one");
}

/// Somebody's own model that takes shorter texts than the longest of the fixed ones
/// is not refused for that; one that takes none is, and so is a known one.
#[test]
fn a_model_that_takes_short_texts_alone_is_checked_by_those() {
    let of = |longest: &str| Files { config: PLAIN.config().replace("400,", longest).into_bytes(), ..files(&PLAIN) };
    for longest in ["400,", "60,", "2,"] {
        let own = Model::of(None, of(longest), None).expect("the made-up model");
        own.check().unwrap_or_else(|e| panic!("a model that takes {longest} words is refused: {e}"));
    }
    let said = Model::of(None, of("1,"), None).expect("the made-up model").check().expect_err("no text fits");
    assert!(said.0.contains("takes no text"), "{said}");
}

/// A model that is known is used only where it makes of the fixed texts what the
/// maker's library made of them: with no such vectors in the build, or with a
/// number that is off, it is refused.
#[test]
fn a_known_model_that_fails_its_own_check_is_not_used() {
    use engram_embed::known::Named;
    use engram_embed::model::CHECKED;
    let none = Named { bytes: 0, sha256: "" };
    let known = |check: Vec<u32>| -> &'static engram_embed::Known {
        Box::leak(Box::new(engram_embed::Known {
            name: "made-up",
            space: "made-up@1",
            good_for: "",
            licence: "",
            from: "",
            files: [none; 3],
            pooling: engram_embed::config::Pooling::First,
            check: Box::leak(check.into_boxed_slice()),
        }))
    };
    // Room for the longest of the fixed texts, letter by letter.
    let wide = |t: &Tiny| Files { config: t.config().replace("400,", "4000,").into_bytes(), ..files(t) };
    let own = Model::of(None, wide(&PLAIN), None).expect("the made-up model");
    own.check().expect("somebody's own gives numbers");
    let right: Vec<u32> = CHECKED
        .iter()
        .flat_map(|text| {
            let Tokens::All(t) = own.tokens(text, usize::MAX) else { panic!("too long") };
            own.vector(&t, &|| false).expect("nobody stops it")
        })
        .map(f32::to_bits)
        .collect();
    let checked = |check: Vec<u32>| Model::of(Some(known(check)), wide(&PLAIN), None).expect("the same model").check();
    checked(right.clone()).expect("the vectors it gives");
    let said = checked(Vec::new()).expect_err("a model nothing vouches for was taken");
    assert!(said.0.contains("no vectors to check"), "{said}");
    let mut off = right;
    let last = off.last_mut().expect("numbers");
    *last = (f32::from_bits(*last) + 0.00003).to_bits();
    let said = checked(off).expect_err("a model that gives other vectors was taken");
    assert!(said.0.contains("text 7 comes out"), "{said}");
}
