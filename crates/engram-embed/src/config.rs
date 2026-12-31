//! What a model's own folder says of it: its architecture, its measures, how a
//! text's vector is taken, and to which lengths it may be cut.
//!
//! The figures come out of the folder's `config.json` and are held within the
//! bounds below before anything is made by them. An architecture this crate has
//! no file for is refused by its name; one more is one more file beside
//! [`crate::modernbert`], and an arm in [`crate::Model::of`].

use serde::Deserialize;

use crate::bounded::Few;
use crate::file::shown;
use crate::{Unusable, unusable};

/// The most numbers a vector has: the most a vector index takes.
pub const MOST_WIDTH: usize = 4096;
/// The most numbers a row has within a layer's second half.
pub const MOST_INNER: usize = 16_384;
/// The most layers.
pub const MOST_LAYERS: usize = 64;
/// The most heads.
pub const MOST_HEADS: usize = 64;
/// The most words.
pub const MOST_WORDS: usize = 1 << 20;
/// The most words of a text a model may say it takes.
pub const MOST_LONGEST: usize = 1 << 20;
/// The largest base its turns go by.
const MOST_BASE: f64 = 1e9;

/// What a layer's second half bends its numbers by.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Activation {
    /// [`crate::numbers::gelu`].
    Gelu,
    /// [`crate::numbers::silu`].
    Silu,
}

/// Which row is a text's vector.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Pooling {
    /// The first one, which stands for the mark a text begins with.
    First,
    /// The mean of all.
    Mean,
}

/// The measures of a model.
#[derive(Debug, Clone, PartialEq)]
pub struct Shape {
    /// Its architecture, as its folder names it.
    pub architecture: String,
    /// The rows of its word table.
    pub words: usize,
    /// The numbers of a row, and of a vector that is not cut.
    pub width: usize,
    /// The numbers of a row within a layer's second half.
    pub inner: usize,
    /// The heads its comparison is divided among.
    pub heads: usize,
    /// Its layers.
    pub layers: usize,
    /// The most words of a text, with its two marks.
    pub longest: usize,
    /// Every so many layers, from the first on, one looks at the whole text.
    pub whole_every: usize,
    /// How far to each side the others look.
    pub near: usize,
    /// The base of the turns in the layers that look at the whole text.
    pub base_whole: f64,
    /// And in those that look near.
    pub base_near: f64,
    /// What is added below a root, so that nothing is divided by nothing.
    pub least: f32,
    /// What the second half bends by.
    pub activation: Activation,
    /// The lengths a vector may be cut to, by the model's own word.
    pub cuts: Vec<usize>,
}

#[derive(Deserialize)]
struct Said {
    model_type: String,
    hidden_size: Option<usize>,
    intermediate_size: Option<usize>,
    num_attention_heads: Option<usize>,
    num_hidden_layers: Option<usize>,
    vocab_size: Option<usize>,
    max_position_embeddings: Option<usize>,
    global_attn_every_n_layers: Option<usize>,
    local_attention: Option<usize>,
    global_rope_theta: Option<f64>,
    local_rope_theta: Option<f64>,
    norm_eps: Option<f64>,
    hidden_activation: Option<String>,
    #[serde(default)]
    attention_bias: bool,
    #[serde(default)]
    mlp_bias: bool,
    #[serde(default)]
    norm_bias: bool,
    #[serde(default)]
    matryoshka_dimensions: Few<usize, 64>,
    layer_types: Option<Few<String, MOST_LAYERS>>,
}

/// The architectures there is a file for.
pub const ARCHITECTURES: [&str; 1] = ["modernbert"];

impl Shape {
    /// The measures in the `config.json` that is `bytes`.
    pub fn of(bytes: &[u8]) -> Result<Shape, Unusable> {
        let said: Said =
            serde_json::from_slice(bytes).map_err(|e| Unusable(format!("the model's config.json cannot be read: {e}")))?;
        if !ARCHITECTURES.contains(&said.model_type.as_str()) {
            return unusable!(
                "a model of the architecture `{}` cannot be computed here: {} can",
                shown(&said.model_type),
                ARCHITECTURES.join(", ")
            );
        }
        let within = |name: &str, x: Option<usize>, most: usize| match x {
            Some(x) if (1..=most).contains(&x) => Ok(x),
            Some(x) => unusable!("the model's `{name}` is {x}, and 1 to {most} is taken"),
            None => unusable!("the model's config.json has no `{name}`"),
        };
        let base = |name: &str, x: Option<f64>| match x {
            Some(x) if (1.0..=MOST_BASE).contains(&x) => Ok(x),
            Some(x) => unusable!("the model's `{name}` is {x}, and 1 to {MOST_BASE} is taken"),
            None => unusable!("the model's config.json has no `{name}`"),
        };
        if said.attention_bias || said.mlp_bias || said.norm_bias {
            return unusable!("the model adds a bias in its layers, which is not computed here");
        }
        let least = said.norm_eps.unwrap_or(1e-5);
        if !(1e-12..=1e-2).contains(&least) {
            return unusable!("the model's `norm_eps` is {least}, and 1e-12 to 1e-2 is taken");
        }
        let shape = Shape {
            words: within("vocab_size", said.vocab_size, MOST_WORDS)?,
            width: within("hidden_size", said.hidden_size, MOST_WIDTH)?,
            inner: within("intermediate_size", said.intermediate_size, MOST_INNER)?,
            heads: within("num_attention_heads", said.num_attention_heads, MOST_HEADS)?,
            layers: within("num_hidden_layers", said.num_hidden_layers, MOST_LAYERS)?,
            longest: within("max_position_embeddings", said.max_position_embeddings, MOST_LONGEST)?,
            whole_every: within("global_attn_every_n_layers", said.global_attn_every_n_layers, MOST_LAYERS)?,
            near: within("local_attention", said.local_attention, MOST_LONGEST)? / 2,
            base_whole: base("global_rope_theta", said.global_rope_theta)?,
            base_near: base("local_rope_theta", said.local_rope_theta.or(said.global_rope_theta))?,
            least: least as f32,
            activation: match said.hidden_activation.as_deref() {
                Some("gelu") | None => Activation::Gelu,
                Some("silu") => Activation::Silu,
                Some(other) => return unusable!("the model's `hidden_activation` is `{}`: gelu and silu are computed", shown(other)),
            },
            cuts: said.matryoshka_dimensions.0,
            architecture: said.model_type,
        };
        if !shape.width.is_multiple_of(shape.heads * 2) {
            return unusable!("the model's rows of {} cannot be divided among {} heads", shape.width, shape.heads);
        }
        if shape.cuts.iter().any(|c| *c == 0 || *c > shape.width) {
            return unusable!("the model says its vectors may be cut to lengths they do not have");
        }
        // A folder may name each layer's kind too: then as they are computed.
        if let Some(Few(kinds)) = said.layer_types {
            let kind = |i: usize| if i.is_multiple_of(shape.whole_every) { "full_attention" } else { "sliding_attention" };
            if kinds.len() != shape.layers || kinds.iter().enumerate().any(|(i, k)| k != kind(i)) {
                return unusable!("the model's `layer_types` are not every {}th layer over the whole text and the others near", shape.whole_every);
            }
        }
        Ok(shape)
    }
}

#[derive(Deserialize)]
struct Pools {
    #[serde(default)]
    pooling_mode_cls_token: bool,
    #[serde(default)]
    pooling_mode_mean_tokens: bool,
    #[serde(default)]
    pooling_mode_max_tokens: bool,
    #[serde(default)]
    pooling_mode_mean_sqrt_len_tokens: bool,
    #[serde(default)]
    pooling_mode_weightedmean_tokens: bool,
    #[serde(default)]
    pooling_mode_lasttoken: bool,
}

impl Pooling {
    /// What the `1_Pooling/config.json` that is `bytes` says.
    pub fn of(bytes: &[u8]) -> Result<Pooling, Unusable> {
        let p: Pools = serde_json::from_slice(bytes)
            .map_err(|e| Unusable(format!("the model's 1_Pooling/config.json cannot be read: {e}")))?;
        let other = p.pooling_mode_max_tokens
            || p.pooling_mode_mean_sqrt_len_tokens
            || p.pooling_mode_weightedmean_tokens
            || p.pooling_mode_lasttoken;
        match (p.pooling_mode_cls_token, p.pooling_mode_mean_tokens, other) {
            (true, false, false) => Ok(Pooling::First),
            (false, true, false) => Ok(Pooling::Mean),
            _ => unusable!("the model takes a text's vector in a way that is not computed here: the first row or the mean of all is"),
        }
    }
}
