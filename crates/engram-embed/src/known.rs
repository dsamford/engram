//! The models this crate knows, each by the length and the SHA-256 of its
//! files. A folder that holds the files of one of them is that model. Another
//! model of an architecture there is a file for is used where whoever names the
//! folder says that it is their own.
//!
//! Both are IBM's, under the Apache License 2.0. By IBM's statement they were
//! not trained on MS MARCO, whose terms forbid commercial use.

use crate::config::Pooling;

/// The version of the computation here: vectors made by another one are of
/// another space.
pub const COMPUTATION: u32 = 1;

/// The files a model is made of, by what they are called in its folder.
pub const NAMES: [&str; 3] = ["config.json", "tokenizer.json", "model.safetensors"];
/// The one more a model has that is somebody's own.
pub const POOLING: &str = "1_Pooling/config.json";
/// The longest each of the three may be, in bytes, in the order of [`NAMES`].
pub const MOST_BYTES: [u64; 3] = [1 << 20, 64 << 20, 2 << 30];

/// A file: its length in bytes, and its SHA-256 in small hex digits.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Named {
    /// Its length in bytes.
    pub bytes: u64,
    /// Its SHA-256.
    pub sha256: &'static str,
}

/// A model that is known.
#[derive(Debug)]
pub struct Known {
    /// What it is called.
    pub name: &'static str,
    /// The space of its vectors: the model, the version of the computation, and
    /// the first digits of its weights' sum.
    pub space: &'static str,
    /// What it is good for, for whoever chooses one.
    pub good_for: &'static str,
    /// Who made it, under which licence.
    pub licence: &'static str,
    /// Where its files are published, at one revision.
    pub from: &'static str,
    /// Its files, in the order of [`NAMES`].
    pub files: [Named; 3],
    /// How a text's vector is taken.
    pub pooling: Pooling,
    /// What the maker's library made of [`crate::model::CHECKED`], one vector after
    /// the other: 32-bit floats, by their bits. Without them the model is not used.
    pub check: &'static [u32],
}

/// Every model that is known.
pub static KNOWN: [Known; 2] = [
    Known {
        name: "granite-embedding-small-english-r2",
        space: "granite-small-english-r2@1-dcbfaf2e",
        good_for: "texts in English",
        licence: "IBM, Granite Embedding; Apache License 2.0",
        from: "https://huggingface.co/ibm-granite/granite-embedding-small-english-r2/resolve/2ab6fa8ea2d674564defd37171ae19079b864b33/",
        files: [
            Named {
                bytes: 1_315,
                sha256: "154518e6452854eb11123ce433d165f2773437aa0f36935d2204249b2c327198",
            },
            Named {
                bytes: 3_583_228,
                sha256: "6c8aaa9a542084f2457eab775d4eeb51f92a70c0fd9de28d5edb0ddec3c08d30",
            },
            Named {
                bytes: 95_332_048,
                sha256: "dcbfaf2ee50d358763cbc0c08e5b045ecbf6aeb02dc0e86ffb910029bf9ebb5f",
            },
        ],
        pooling: Pooling::First,
        check: &crate::check::small::SMALL,
    },
    Known {
        name: "granite-embedding-97m-multilingual-r2",
        space: "granite-97m-multilingual-r2@1-f3ea88b2",
        good_for: "texts in other languages, or in several",
        licence: "IBM, Granite Embedding; Apache License 2.0",
        from: "https://huggingface.co/ibm-granite/granite-embedding-97m-multilingual-r2/resolve/d0638e6c9b1f30388df3fd3187951b547c422883/",
        files: [
            Named {
                bytes: 1_216,
                sha256: "de948b0bdc6f356afad7a84b276d8dd7e7fe10fb9add1bb5e610621c28e41ebc",
            },
            Named {
                bytes: 25_301_672,
                sha256: "4f2842d568e2724370aec203652a42ac783c7937f8347a1a2cc7506d71f1582f",
            },
            Named {
                bytes: 194_889_568,
                sha256: "f3ea88b230492811046145513710e76b4cc8c2ad49e8708da0e7247e548903be",
            },
        ],
        pooling: Pooling::First,
        check: &crate::check::multilingual::MULTILINGUAL,
    },
];
