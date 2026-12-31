//! A model as it is used: a text's words, their rows, and of those the vector.

use crate::config::{Pooling, Shape};
use crate::known::Known;
use crate::modernbert::ModernBert;
use crate::numbers::dot;
use crate::tokenizer::{Tokenizer, Tokens};
use crate::{Unusable, unusable};

/// The computation was told to stop.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Stopped;

/// An architecture: what turns words into rows. Each is a file of its own.
pub trait Encoder: Send + Sync {
    /// Its measures.
    fn shape(&self) -> &Shape;
    /// What it holds in memory, in bytes.
    fn held(&self) -> usize;
    /// The most memory a text of `n` words takes beside that, in bytes.
    fn room_for(&self, n: usize) -> usize;
    /// A row for each of `tokens`, of which there is at least one. `stop` is
    /// asked before each block of a weight, however large the weight is, and ends
    /// it.
    fn rows(&self, tokens: &[u32], stop: &dyn Fn() -> bool) -> Result<Vec<f32>, Stopped>;
}

/// The bytes of a model's files.
pub struct Files {
    /// `config.json`.
    pub config: Vec<u8>,
    /// `tokenizer.json`.
    pub words: Vec<u8>,
    /// `model.safetensors`.
    pub weights: Vec<u8>,
    /// `1_Pooling/config.json`, of a model this crate does not know.
    pub pooling: Option<Vec<u8>>,
}

/// A model, ready to be asked.
pub struct Model {
    known: Option<&'static Known>,
    encoder: Box<dyn Encoder>,
    tokenizer: Tokenizer,
    pooling: Pooling,
    length: usize,
}

impl std::fmt::Debug for Model {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "Model({}, {})", self.known.map_or("somebody's own", |k| k.name), self.length)
    }
}

impl Model {
    /// The model of `files`, whose vectors are cut to `length` numbers where one
    /// is given. `known`: which one it is, where whoever hands the files over has
    /// found their sums to be the ones it names.
    pub fn of(known: Option<&'static Known>, files: Files, length: Option<usize>) -> Result<Model, Unusable> {
        let shape = Shape::of(&files.config)?;
        let pooling = match (known, &files.pooling) {
            (Some(k), _) => k.pooling,
            (None, Some(p)) => Pooling::of(p)?,
            (None, None) => return unusable!("the model's folder has no 1_Pooling/config.json, which says how a text's vector is taken"),
        };
        let cut = match length {
            None => shape.width,
            Some(n) if n == shape.width || shape.cuts.contains(&n) => n,
            Some(n) if shape.cuts.is_empty() => {
                return unusable!("the model does not say that its vectors may be cut: they have {} numbers, not {n}", shape.width);
            }
            Some(n) => return unusable!("the model's vectors may be cut to {:?} numbers, not to {n}", shape.cuts),
        };
        let tokenizer = Tokenizer::of(&files.words, shape.words)?;
        drop(files.words);
        let encoder: Box<dyn Encoder> = match shape.architecture.as_str() {
            "modernbert" => Box::new(ModernBert::of(shape, files.weights)?),
            other => return unusable!("a model of the architecture `{other}` cannot be computed here"),
        };
        Ok(Model {
            known,
            encoder,
            tokenizer,
            pooling,
            length: cut,
        })
    }

    /// How many numbers its vectors have.
    #[must_use]
    pub fn length(&self) -> usize {
        self.length
    }

    /// The most words of a text it takes, with the two marks.
    #[must_use]
    pub fn longest(&self) -> usize {
        self.encoder.shape().longest
    }

    /// What it holds in memory, in bytes.
    #[must_use]
    pub fn held(&self) -> usize {
        self.encoder.held() + self.tokenizer.held()
    }

    /// The most memory a text of `n` words takes beside that, in bytes.
    #[must_use]
    pub fn room_for(&self, n: usize) -> usize {
        self.encoder.room_for(n)
    }

    /// The words of `text` with the marks of its beginning and its end, if they
    /// are `most` at the most.
    #[must_use]
    pub fn tokens(&self, text: &str, most: usize) -> Tokens {
        self.tokenizer.cut(text, most.min(self.longest()))
    }

    /// The vector of the words `tokens`, of length 1. `stop` ends it, within a
    /// part of a layer.
    pub fn vector(&self, tokens: &[u32], stop: &dyn Fn() -> bool) -> Result<Vec<f32>, Stopped> {
        let width = self.encoder.shape().width;
        if tokens.is_empty() {
            return Ok(vec![0.0; self.length]);
        }
        let rows = self.encoder.rows(tokens, stop)?;
        let mut v = match self.pooling {
            Pooling::First => rows[..width].to_vec(),
            Pooling::Mean => {
                let mut v = vec![0.0f32; width];
                for row in rows.chunks_exact(width) {
                    v.iter_mut().zip(row).for_each(|(a, x)| *a += x);
                }
                v
            }
        };
        v.truncate(self.length);
        let size = dot(&v, &v).sqrt().max(1e-12);
        v.iter_mut().for_each(|x| *x /= size);
        Ok(v)
    }

    /// Whether it makes of a few fixed texts what it has to: of a model this
    /// crate knows, what the maker's own library made of them; of somebody's
    /// own, numbers, of those that are not longer than it takes.
    pub fn check(&self) -> Result<(), Unusable> {
        self.check_until(&|| false)
    }

    /// [`Model::check`], which `stop` ends with a refusal.
    pub fn check_until(&self, stop: &dyn Fn() -> bool) -> Result<(), Unusable> {
        let (name, due) = match self.known {
            Some(k) => (k.name, k.check),
            None => ("the model", &[][..]),
        };
        let width = self.encoder.shape().width;
        let known = self.known.is_some();
        if known && self.length != width {
            return unusable!("`{name}` is checked by its whole vectors, so it is not used with shorter ones");
        }
        if known && due.len() != CHECKED.len() * width {
            return unusable!("this build has no vectors to check `{name}` by, so it is not used");
        }
        let mut asked = 0;
        for (i, text) in CHECKED.iter().enumerate() {
            let tokens = match self.tokens(text, usize::MAX) {
                Tokens::All(tokens) => tokens,
                // Somebody's own may take no longer ones, and is asked the others.
                Tokens::TooMany if !known => continue,
                Tokens::TooMany => return unusable!("{name} fails its own check: text {i} is too long for it"),
            };
            asked += 1;
            let Ok(is) = self.vector(&tokens, stop) else {
                return unusable!("the check of {name} was told to stop");
            };
            // Of length 1, which a vector of nothing is not, nor one of no number.
            if is.len() != self.length || !(0.999..=1.001).contains(&dot(&is, &is)) {
                return unusable!("{name} fails its own check: text {i} gives no vector");
            }
            if known {
                let far = is
                    .iter()
                    .zip(&due[i * width..])
                    .map(|(x, b)| (x - f32::from_bits(*b)).abs())
                    .fold(0.0f32, |far, d| if d.is_nan() { f32::INFINITY } else { far.max(d) });
                if far > MOST_APART {
                    return unusable!("{name} fails its own check: text {i} comes out {far} away from its vector");
                }
            }
        }
        if asked == 0 {
            return unusable!("{name} takes no text at all: the longest it takes has {} words", self.longest());
        }
        Ok(())
    }
}

/// How far a number may be from the one the maker's library gives.
///
/// Over some three hundred texts and both models that are known the furthest was
/// 3.2e-7: this is thirty times that. What a text gives here is the same on every
/// machine, and the numbers it is held against are written in the source, so
/// another processor moves neither. The room is for numbers made anew by the
/// maker's library, which adds up in another order on another processor; in 32
/// bits it is itself up to 2e-7 from what it gives in 64.
pub const MOST_APART: f32 = 1e-5;

/// The texts [`Model::check`] embeds: a question, a sentence, no text at all,
/// other scripts, digits, white space, a line of a program, and one long enough
/// for the layers that look near to matter.
///
/// The numbers in [`crate::check`] are of these and of no others. The SHA-256 of
/// all eight, each with its length in bytes before it (64 bits, the lowest byte
/// first), is
/// `0ee4df8c918ac53dee4d06c6d46cad271187cb78246cfef0619c050a0c7c1d51`.
pub const CHECKED: [&str; 8] = [
    "Who repaired the ladder at the old mill?",
    "The ferry was painted green after the committee had voted.",
    "",
    "Die Brücke am Hafen; Le pont du port; 港の橋; мост в порту",
    "7 42 1999 123456789 3.14159 1,000,000",
    "one  two   three    four\n\n\tfive ",
    "fn main() { println!(\"{}\", 1 + 2); } // it's 'quoted'",
    "The kettle was sold at auction. The orchard is closed on Mondays. The lantern failed twice before the inspector came. \
     The violin lost its key while the river was low. The glacier was measured again so that visitors could see it. The \
     market was photographed from the air. The compass needs a new belt until the spare part arrives. The bakery opened in \
     spring because the winter had been long. The engine is heated with wood. The garden was moved by hand although nobody \
     had asked for it. The library was repaired. The quarry was painted green. The workshop failed twice.",
];
