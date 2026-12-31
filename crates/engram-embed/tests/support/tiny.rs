//! A model small enough to be made up as a test runs: its folder's files, of
//! weights drawn from a seed, and the same computation written once more, slowly
//! and in 64 bits.
#![allow(dead_code, reason = "each test that takes this file in uses a part of it")]

use std::fmt::Write as _;

/// The measures of a made-up model.
#[derive(Clone, Copy)]
pub struct Tiny {
    pub width: usize,
    pub inner: usize,
    pub heads: usize,
    pub layers: usize,
    /// `gelu` or `silu`.
    pub bends: &'static str,
    /// The first row's vector, or the mean of all.
    pub first: bool,
    /// The kind its file writes numbers in.
    pub kind: &'static str,
    pub seed: u64,
}

pub const PLAIN: Tiny = Tiny {
    width: 16,
    inner: 24,
    heads: 2,
    layers: 5,
    bends: "gelu",
    first: true,
    kind: "BF16",
    seed: 7,
};

/// Every third layer looks at all, the others two words to each side.
const WHOLE_EVERY: usize = 3;
const NEAR: usize = 2;
const BASES: (f64, f64) = (400.0, 81.0);

/// The words past the 256 single bytes, each made of two before it.
const MADE: [(&str, &str); 9] = [("t", "h"), ("th", "e"), ("a", "n"), ("an", "d"), ("Ġ", "the"), ("r", "e"), ("i", "n"), ("in", "g"), ("Ġ", "Ġ")];
pub const BEGIN: u32 = 256 + MADE.len() as u32;
pub const END: u32 = BEGIN + 1;
/// A word that is found before a text is split.
pub const ADDED: (&str, u32) = ("      ", END + 1);
const WORDS: usize = 256 + MADE.len() + 3;

/// The characters bytes are written by in a word list.
fn written(b: u8) -> char {
    let plain = |b: u32| matches!(b, 0x21..=0x7e | 0xa1..=0xac | 0xae..=0xff);
    let b = u32::from(b);
    let c = if plain(b) { b } else { 256 + (0..b).filter(|x| !plain(*x)).count() as u32 };
    char::from_u32(c).expect("a character")
}

fn quoted(s: &str) -> String {
    format!("\"{}\"", s.replace('\\', "\\\\").replace('"', "\\\""))
}

impl Tiny {
    pub fn config(&self) -> String {
        format!(
            "{{\"model_type\": \"modernbert\", \"hidden_size\": {}, \"intermediate_size\": {}, \"num_attention_heads\": {}, \
             \"num_hidden_layers\": {}, \"vocab_size\": {WORDS}, \"max_position_embeddings\": 400, \"global_attn_every_n_layers\": {WHOLE_EVERY}, \
             \"local_attention\": {}, \"global_rope_theta\": {}, \"local_rope_theta\": {}, \"norm_eps\": 1e-5, \
             \"hidden_activation\": \"{}\", \"matryoshka_dimensions\": [{}]}}",
            self.width,
            self.inner,
            self.heads,
            self.layers,
            2 * NEAR,
            BASES.0,
            BASES.1,
            self.bends,
            self.width / 2
        )
    }

    pub fn pooling(&self) -> String {
        format!("{{\"word_embedding_dimension\": {}, \"pooling_mode_cls_token\": {}, \"pooling_mode_mean_tokens\": {}}}", self.width, self.first, !self.first)
    }

    pub fn words(&self) -> String {
        let mut vocab: Vec<String> = (0..=255u8).map(|b| format!("{}: {b}", quoted(&written(b).to_string()))).collect();
        let mut merges = Vec::new();
        for (i, (a, b)) in MADE.iter().enumerate() {
            vocab.push(format!("{}: {}", quoted(&format!("{a}{b}")), 256 + i));
            merges.push(quoted(&format!("{a} {b}")));
        }
        format!(
            "{{\"version\": \"1.0\", \"normalizer\": {{\"type\": \"NFC\"}}, \
             \"pre_tokenizer\": {{\"type\": \"ByteLevel\", \"add_prefix_space\": false, \"trim_offsets\": true, \"use_regex\": true}}, \
             \"post_processor\": {{\"type\": \"TemplateProcessing\", \"single\": [{{\"SpecialToken\": {{\"id\": \"[B]\", \"type_id\": 0}}}}, \
             {{\"Sequence\": {{\"id\": \"A\", \"type_id\": 0}}}}, {{\"SpecialToken\": {{\"id\": \"[E]\", \"type_id\": 0}}}}], \
             \"special_tokens\": {{\"[B]\": {{\"id\": \"[B]\", \"ids\": [{BEGIN}], \"tokens\": [\"[B]\"]}}, \
             \"[E]\": {{\"id\": \"[E]\", \"ids\": [{END}], \"tokens\": [\"[E]\"]}}}}}}, \
             \"added_tokens\": [{{\"id\": {BEGIN}, \"content\": \"[B]\", \"special\": true}}, {{\"id\": {END}, \"content\": \"[E]\", \"special\": true}}, \
             {{\"id\": {}, \"content\": \"{}\", \"special\": false}}], \
             \"model\": {{\"type\": \"BPE\", \"vocab\": {{{}}}, \"merges\": [{}]}}}}",
            ADDED.1,
            ADDED.0,
            vocab.join(", "),
            merges.join(", ")
        )
    }

    /// Every tensor: its name, its shape, its numbers.
    pub fn tensors(&self) -> Vec<(String, Vec<usize>, Vec<f64>)> {
        let (w, n) = (self.width, self.inner);
        let mut names = vec![
            ("embeddings.tok_embeddings".to_string(), vec![WORDS, w]),
            ("embeddings.norm".to_string(), vec![w]),
            ("final_norm".to_string(), vec![w]),
        ];
        for i in 0..self.layers {
            for (name, shape) in [
                ("attn_norm", vec![w]),
                ("mlp_norm", vec![w]),
                ("attn.Wqkv", vec![3 * w, w]),
                ("attn.Wo", vec![w, w]),
                ("mlp.Wi", vec![2 * n, w]),
                ("mlp.Wo", vec![w, n]),
            ] {
                if i > 0 || name != "attn_norm" {
                    names.push((format!("layers.{i}.{name}"), shape));
                }
            }
        }
        let mut x = self.seed;
        names
            .into_iter()
            .map(|(name, shape)| {
                let numbers = (0..shape.iter().product::<usize>())
                    .map(|_| {
                        x = x.wrapping_mul(6_364_136_223_846_793_005).wrapping_add(1_442_695_040_888_963_407);
                        // 0.5 to 1.5 for a norm, -0.5 to 0.5 for the rest, in
                        // steps each kind of number writes without loss.
                        let step = f64::from((x >> 40) as u8 & 0x7f) / 128.0;
                        if shape.len() == 1 { 0.5 + step } else { step - 0.5 }
                    })
                    .collect();
                (format!("{name}.weight"), shape, numbers)
            })
            .collect()
    }

    pub fn weights(&self) -> Vec<u8> {
        let (mut head, mut data) = (String::from("{\"__metadata__\": {\"format\": \"pt\"}"), Vec::new());
        for (name, shape, numbers) in self.tensors() {
            let from = data.len();
            for x in numbers {
                let x = x as f32;
                match self.kind {
                    "F32" => data.extend_from_slice(&x.to_le_bytes()),
                    "BF16" => data.extend_from_slice(&((x.to_bits() >> 16) as u16).to_le_bytes()),
                    "F16" => {
                        // Every number here is 0 or a normal half float.
                        let b = x.to_bits();
                        let h = if x == 0.0 { 0 } else { ((b >> 16) & 0x8000) | ((b & 0x7fff_ffff) - (112 << 23)) >> 13 };
                        data.extend_from_slice(&(h as u16).to_le_bytes());
                    }
                    other => panic!("{other}"),
                }
            }
            write!(head, ", \"{name}\": {{\"dtype\": \"{}\", \"shape\": {shape:?}, \"data_offsets\": [{from}, {}]}}", self.kind, data.len()).expect("written");
        }
        head.push('}');
        let mut out = (head.len() as u64).to_le_bytes().to_vec();
        out.extend_from_slice(head.as_bytes());
        out.extend_from_slice(&data);
        out
    }

    /// The four files, in `dir`.
    pub fn write(&self, dir: &std::path::Path) {
        std::fs::create_dir_all(dir.join("1_Pooling")).expect("a folder");
        for (name, bytes) in [
            ("config.json", self.config().into_bytes()),
            ("tokenizer.json", self.words().into_bytes()),
            ("model.safetensors", self.weights()),
            ("1_Pooling/config.json", self.pooling().into_bytes()),
        ] {
            std::fs::write(dir.join(name), bytes).expect("written");
        }
    }

    /// The vector of `tokens`, by the description of the architecture and nothing
    /// else: one number after another, in 64 bits.
    pub fn slow(&self, tokens: &[u32], length: usize) -> Vec<f64> {
        let all = self.tensors();
        let of = |name: &str| &all.iter().find(|t| t.0 == format!("{name}.weight")).unwrap_or_else(|| panic!("{name}")).2;
        let (w, n) = (self.width, tokens.len());
        let norm = |rows: &[Vec<f64>], by: &[f64]| -> Vec<Vec<f64>> {
            rows.iter()
                .map(|r| {
                    let mean = r.iter().sum::<f64>() / w as f64;
                    let spread = (r.iter().map(|x| (x - mean).powi(2)).sum::<f64>() / w as f64 + 1e-5).sqrt();
                    r.iter().zip(by).map(|(x, b)| (x - mean) / spread * b).collect()
                })
                .collect()
        };
        let times = |rows: &[Vec<f64>], by: &[f64]| -> Vec<Vec<f64>> {
            rows.iter().map(|r| by.chunks(r.len()).map(|b| b.iter().zip(r).map(|(b, x)| b * x).sum()).collect()).collect()
        };
        let table = of("embeddings.tok_embeddings");
        let mut rows: Vec<Vec<f64>> = tokens.iter().map(|t| table[*t as usize * w..][..w].to_vec()).collect();
        rows = norm(&rows, of("embeddings.norm"));
        for i in 0..self.layers {
            let whole = i % WHOLE_EVERY == 0;
            let normed = if i == 0 { rows.clone() } else { norm(&rows, of(&format!("layers.{i}.attn_norm"))) };
            let asked = times(&normed, of(&format!("layers.{i}.attn.Wqkv")));
            let size = w / self.heads;
            let base: f64 = if whole { BASES.0 } else { BASES.1 };
            let turned = |t: usize, part: usize, h: usize| -> Vec<f64> {
                let x = &asked[t][part * w + h * size..][..size];
                (0..size)
                    .map(|j| {
                        let pair = j % (size / 2);
                        let angle = t as f64 / base.powf(2.0 * pair as f64 / size as f64);
                        let (a, b) = (x[pair], x[pair + size / 2]);
                        if j < size / 2 { a * angle.cos() - b * angle.sin() } else { b * angle.cos() + a * angle.sin() }
                    })
                    .collect()
            };
            let mut took = vec![vec![0.0; w]; n];
            for h in 0..self.heads {
                for (t, took) in took.iter_mut().enumerate() {
                    let q = turned(t, 0, h);
                    let near: Vec<usize> = (0..n).filter(|u| whole || t.abs_diff(*u) <= NEAR).collect();
                    let like: Vec<f64> = near
                        .iter()
                        .map(|u| (turned(*u, 1, h).iter().zip(&q).map(|(k, q)| k * q).sum::<f64>() / (size as f64).sqrt()).exp())
                        .collect();
                    let all: f64 = like.iter().sum();
                    for (u, l) in near.iter().zip(&like) {
                        for j in 0..size {
                            took[h * size + j] += l / all * asked[*u][2 * w + h * size + j];
                        }
                    }
                }
            }
            let add = |rows: &mut Vec<Vec<f64>>, more: Vec<Vec<f64>>| {
                for (r, m) in rows.iter_mut().zip(more) {
                    r.iter_mut().zip(m).for_each(|(r, m)| *r += m);
                }
            };
            add(&mut rows, times(&took, of(&format!("layers.{i}.attn.Wo"))));
            let wide = times(&norm(&rows, of(&format!("layers.{i}.mlp_norm"))), of(&format!("layers.{i}.mlp.Wi")));
            let bent: Vec<Vec<f64>> = wide
                .iter()
                .map(|r| {
                    let (a, g) = r.split_at(self.inner);
                    a.iter().zip(g).map(|(a, g)| g * if self.bends == "gelu" { a * below(*a) } else { a / (1.0 + (-a).exp()) }).collect()
                })
                .collect();
            add(&mut rows, times(&bent, of(&format!("layers.{i}.mlp.Wo"))));
        }
        rows = norm(&rows, of("final_norm"));
        let mut v = if self.first { rows[0].clone() } else { (0..w).map(|j| rows.iter().map(|r| r[j]).sum()).collect() };
        v.truncate(length);
        let size = v.iter().map(|x| x * x).sum::<f64>().sqrt();
        v.iter().map(|x| x / size).collect()
    }
}

/// The share of a normal distribution below `x`: its density added up in small
/// steps from far below.
fn below(x: f64) -> f64 {
    if x < -12.0 {
        return 0.0;
    }
    let steps = 4000;
    let step = (x + 12.0) / f64::from(steps);
    let density = |t: f64| (-t * t / 2.0).exp() / (2.0 * std::f64::consts::PI).sqrt();
    // Simpson's rule.
    (0..steps)
        .map(|i| {
            let a = -12.0 + f64::from(i) * step;
            step / 6.0 * (density(a) + 4.0 * density(a + step / 2.0) + density(a + step))
        })
        .sum()
}
