//! Text into vectors inside the process.
//!
//! A small embedding model, computed in plain Rust on the thread that asks. It
//! is for occasional use: a question embedded as it is asked, a few texts at a
//! time. A model is a folder of files somebody else made. Those this crate knows
//! stand in [`KNOWN`], each file with its length and its SHA-256; another one is
//! computed where it is of an architecture there is a file for and whoever names
//! it says that it is their own.
//!
//! * [`Model::of`] reads the files' BYTES as if they were made to do harm: how
//!   many numbers a vector has, how many layers there are, how a text is split,
//!   all of it comes out of the folder and is held within bounds, and every
//!   length and shape against what is there.
//! * [`Model::check`] embeds a few fixed texts and, of a model that is known,
//!   compares them with what the maker's own library made of them. A model that
//!   does not pass is not used.
//! * [`Model::tokens`] cuts a text into the words of the model, and
//!   [`Model::vector`] makes a vector of length 1 of them.
//!
//! # The same bits everywhere
//!
//! One text gives one vector, to the last bit, on every machine: sums are added
//! in one fixed order over sixteen lanes, no multiplication is fused with an
//! addition, and the exponential, the error function, the sine and the cosine
//! are the ones written here ([`numbers`]) and not the platform's.
#![forbid(unsafe_code)]

mod bounded;
pub mod check;
pub mod config;
pub mod file;
pub mod known;
pub mod model;
pub mod modernbert;
pub mod numbers;
pub mod tokenizer;
pub mod words;

pub use known::{KNOWN, Known};
pub use model::{Files, Model, Stopped};
pub use tokenizer::Tokens;

/// Why a model's files are not taken.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Unusable(pub String);

impl std::fmt::Display for Unusable {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for Unusable {}

/// `Err(Unusable(..))` of a formatted reason.
macro_rules! unusable {
    ($($t:tt)*) => { Err($crate::Unusable(format!($($t)*))) };
}
pub(crate) use unusable;
