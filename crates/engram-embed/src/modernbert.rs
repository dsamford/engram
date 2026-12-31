//! ModernBERT: an encoder that reads all of a text at once.
//!
//! Each word becomes a row of numbers. A layer lets every row take from the
//! others what is like it (most layers only from its neighbours), then works on
//! each row by itself; both add to what was there. Positions come in by turning
//! the rows as they are compared.
//!
//! The weights stay as they lie in the file and are widened a block at a time as
//! they are used.

use crate::config::{Activation, Shape};
use crate::file::{Tensor, Weights};
use crate::model::{Encoder, Stopped};
use crate::numbers::{LANES, add_scaled, dot, gelu, root, silu, sin_cos, softmax};
use crate::{Unusable, unusable};

/// How many rows of a weight are widened at once: with 384 columns, 96 KiB.
const BLOCK: usize = 64;

struct Layer {
    /// The first layer has none.
    norm: Option<Vec<f32>>,
    ask: Tensor,
    out: Tensor,
    second_norm: Vec<f32>,
    widen: Tensor,
    narrow: Tensor,
}

/// The encoder.
pub struct ModernBert {
    shape: Shape,
    bytes: Vec<u8>,
    table: Tensor,
    table_norm: Vec<f32>,
    layers: Vec<Layer>,
    last_norm: Vec<f32>,
    turns_whole: Vec<f32>,
    turns_near: Vec<f32>,
}

/// By how much each of `pairs` pairs is turned from one word to the next.
fn turns(base: f64, pairs: usize) -> Vec<f32> {
    let r = root(base, pairs);
    let mut power = 1.0f64;
    (0..pairs)
        .map(|_| {
            let by = 1.0 / power as f32;
            power *= r;
            by
        })
        .collect()
}

impl ModernBert {
    /// Of the measures `shape` and the weights' file `weights`.
    pub fn of(shape: Shape, weights: Vec<u8>) -> Result<ModernBert, Unusable> {
        let s = &shape;
        let mut file = Weights::of(weights)?;
        let table = file.take("embeddings.tok_embeddings.weight", s.words, s.width)?;
        let mut norms = vec![file.take("embeddings.norm.weight", 1, s.width)?, file.take("final_norm.weight", 1, s.width)?];
        let mut tensors = Vec::with_capacity(s.layers);
        for i in 0..s.layers {
            let mut at = |name: &str, rows: usize, columns: usize| file.take(&format!("layers.{i}.{name}.weight"), rows, columns);
            if i > 0 {
                norms.push(at("attn_norm", 1, s.width)?);
            }
            norms.push(at("mlp_norm", 1, s.width)?);
            tensors.push([
                at("attn.Wqkv", 3 * s.width, s.width)?,
                at("attn.Wo", s.width, s.width)?,
                at("mlp.Wi", 2 * s.inner, s.width)?,
                at("mlp.Wo", s.width, s.inner)?,
            ]);
        }
        let bytes = file.done()?;
        // In the order they were taken above.
        let norms: Vec<Vec<f32>> = norms
            .into_iter()
            .map(|t| {
                let mut v = vec![0.0f32; s.width];
                t.widen(&bytes, 0, &mut v);
                v
            })
            .collect();
        let mut norms = norms.into_iter();
        let mut norm = || match norms.next() {
            Some(v) => Ok(v),
            None => unusable!("a layer has no norm"),
        };
        let (table_norm, last_norm) = (norm()?, norm()?);
        let mut layers = Vec::with_capacity(s.layers);
        for (i, [ask, out, widen, narrow]) in tensors.into_iter().enumerate() {
            layers.push(Layer {
                norm: if i > 0 { Some(norm()?) } else { None },
                ask,
                out,
                second_norm: norm()?,
                widen,
                narrow,
            });
        }
        let pairs = s.width / s.heads / 2;
        Ok(ModernBert {
            turns_whole: turns(s.base_whole, pairs),
            turns_near: turns(s.base_near, pairs),
            table,
            table_norm,
            layers,
            last_norm,
            bytes,
            shape,
        })
    }

    /// `out`, a row for each of `rows`: the products of the row with every row
    /// of `by`.
    fn times(&self, by: &Tensor, rows: &[f32], out: &mut [f32], block: &mut [f32], stop: &dyn Fn() -> bool) -> Result<(), Stopped> {
        self.products(by, rows, block, stop, |t, o, x| out[t * by.rows + o] = x)
    }

    /// [`ModernBert::times`], added to `out`.
    fn add_times(&self, by: &Tensor, rows: &[f32], out: &mut [f32], block: &mut [f32], stop: &dyn Fn() -> bool) -> Result<(), Stopped> {
        self.products(by, rows, block, stop, |t, o, x| out[t * by.rows + o] += x)
    }

    /// Nearly all of the time goes by here: `stop` is asked before each block.
    fn products(
        &self,
        by: &Tensor,
        rows: &[f32],
        block: &mut [f32],
        stop: &dyn Fn() -> bool,
        mut put: impl FnMut(usize, usize, f32),
    ) -> Result<(), Stopped> {
        for from in (0..by.rows).step_by(BLOCK) {
            if stop() {
                return Err(Stopped);
            }
            let some = BLOCK.min(by.rows - from);
            let block = &mut block[..some * by.columns];
            by.widen(&self.bytes, from, block);
            for (t, row) in rows.chunks_exact(by.columns).enumerate() {
                for (o, w) in block.chunks_exact(by.columns).enumerate() {
                    put(t, from + o, dot(row, w));
                }
            }
        }
        Ok(())
    }

    /// Each row takes from those at most `near` away what is like it. `asked`
    /// has, for each, what it asks with, what it is found by and what it gives;
    /// `out` gets what each took.
    fn compare(&self, asked: &mut [f32], out: &mut [f32], turns: &[(f32, f32)], near: usize) {
        let (width, heads) = (self.shape.width, self.shape.heads);
        let size = width / heads;
        let n = out.len() / width;
        let scale = 1.0 / (size as f32).sqrt();
        // One head's rows side by side, so that a sum runs over what lies
        // together.
        let (mut finds, mut gives) = (vec![0.0f32; n * size], vec![0.0f32; n * size]);
        let mut parts = vec![0.0f32; n];
        out.fill(0.0);
        for h in 0..heads {
            for t in 0..n {
                let row = &mut asked[t * 3 * width..][..3 * width];
                let of = |part: usize| part * width + h * size..part * width + (h + 1) * size;
                let turn_by = &turns[t * size / 2..][..size / 2];
                turn(&mut row[of(0)], turn_by);
                turn(&mut row[of(1)], turn_by);
                finds[t * size..][..size].copy_from_slice(&row[of(1)]);
                gives[t * size..][..size].copy_from_slice(&row[of(2)]);
            }
            for t in 0..n {
                let (from, to) = (t.saturating_sub(near), n.min(t.saturating_add(near).saturating_add(1)));
                let asks = &asked[t * 3 * width + h * size..][..size];
                let parts = &mut parts[..to - from];
                for (p, f) in parts.iter_mut().zip(finds[from * size..to * size].chunks_exact(size)) {
                    *p = dot(asks, f) * scale;
                }
                softmax(parts);
                let got = &mut out[t * width + h * size..][..size];
                for (p, g) in parts.iter().zip(gives[from * size..to * size].chunks_exact(size)) {
                    add_scaled(got, *p, g);
                }
            }
        }
    }
}

impl Encoder for ModernBert {
    fn shape(&self) -> &Shape {
        &self.shape
    }

    fn held(&self) -> usize {
        self.bytes.capacity()
    }

    fn room_for(&self, n: usize) -> usize {
        let s = &self.shape;
        // The rows twice, what is asked, what is widened, one head's rows and
        // turns, and a block of a weight.
        4 * (n * (5 * s.width + 2 * s.inner + 4 * s.width / s.heads + 1) + BLOCK * s.width.max(s.inner))
    }

    fn rows(&self, tokens: &[u32], stop: &dyn Fn() -> bool) -> Result<Vec<f32>, Stopped> {
        let s = &self.shape;
        let (n, width, inner) = (tokens.len(), s.width, s.inner);
        let mut rows = vec![0.0f32; n * width];
        for (row, t) in rows.chunks_exact_mut(width).zip(tokens) {
            // A number past the table is none of the word list's.
            self.table.widen(&self.bytes, (*t as usize).min(s.words - 1), row);
        }
        normalise(&mut rows, &self.table_norm, s.least);
        let turns = [turned(n, &self.turns_whole), turned(n, &self.turns_near)];
        let mut normed = vec![0.0f32; n * width];
        let mut asked = vec![0.0f32; n * 3 * width];
        let mut wide = vec![0.0f32; n * 2 * inner];
        let mut block = vec![0.0f32; BLOCK * width.max(inner)];
        for (i, layer) in self.layers.iter().enumerate() {
            let whole = i % s.whole_every == 0;
            normed.copy_from_slice(&rows);
            if let Some(norm) = &layer.norm {
                normalise(&mut normed, norm, s.least);
            }
            self.times(&layer.ask, &normed, &mut asked, &mut block, stop)?;
            self.compare(&mut asked, &mut normed, &turns[usize::from(!whole)], if whole { n } else { s.near });
            self.add_times(&layer.out, &normed, &mut rows, &mut block, stop)?;
            normed.copy_from_slice(&rows);
            normalise(&mut normed, &layer.second_norm, s.least);
            self.times(&layer.widen, &normed, &mut wide, &mut block, stop)?;
            for t in 0..n {
                // The first half bent, times the second.
                let (bent, gate) = wide[t * 2 * inner..][..2 * inner].split_at_mut(inner);
                match s.activation {
                    Activation::Gelu => bent.iter_mut().zip(gate).for_each(|(x, g)| *x = gelu(*x) * *g),
                    Activation::Silu => bent.iter_mut().zip(gate).for_each(|(x, g)| *x = silu(*x) * *g),
                }
                // Each row's right after the one before.
                wide.copy_within(t * 2 * inner..t * 2 * inner + inner, t * inner);
            }
            self.add_times(&layer.narrow, &wide[..n * inner], &mut rows, &mut block, stop)?;
        }
        normalise(&mut rows, &self.last_norm, s.least);
        Ok(rows)
    }
}

/// Every row of `rows` less its mean, over how far it spreads, times `by`.
fn normalise(rows: &mut [f32], by: &[f32], least: f32) {
    let part = 1.0 / by.len() as f32;
    for row in rows.chunks_exact_mut(by.len()) {
        let mean = sum(row) * part;
        row.iter_mut().for_each(|x| *x -= mean);
        let spread = 1.0 / (dot(row, row) * part + least).sqrt();
        row.iter_mut().zip(by).for_each(|(x, b)| *x = *x * spread * b);
    }
}

/// The sum of `row`, in lanes.
fn sum(row: &[f32]) -> f32 {
    let mut acc = [0.0f32; LANES];
    for part in row.chunks(LANES) {
        for (s, x) in acc.iter_mut().zip(part) {
            *s += x;
        }
    }
    acc.iter().sum()
}

/// The cosine and the sine each pair is turned by, for each of `n` places.
fn turned(n: usize, turns: &[f32]) -> Vec<(f32, f32)> {
    (0..n)
        .flat_map(|t| {
            turns.iter().map(move |by| {
                let (sin, cos) = sin_cos(f64::from(t as f32 * by));
                (cos as f32, sin as f32)
            })
        })
        .collect()
}

/// `row` turned: its first half and its second half are the two sides of each
/// pair.
fn turn(row: &mut [f32], by: &[(f32, f32)]) {
    let (a, b) = row.split_at_mut(by.len());
    for ((x, y), (cos, sin)) in a.iter_mut().zip(b).zip(by) {
        (*x, *y) = (*x * cos - *y * sin, *y * cos + *x * sin);
    }
}
