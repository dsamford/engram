//! The weights' file: a head in JSON that names each tensor, its kind, its shape
//! and where it lies, then the numbers.
//!
//! The file is read as if somebody had made it to do harm. The head is no longer
//! than [`MOST_HEAD_BYTES`]; a tensor is taken only by the name, the kind and the
//! shape the model asks for, and only where its stretch is as long as that shape
//! says; the stretches follow each other without a hole or an overlap and end
//! where the file does. Nothing in it is ever run.

use std::collections::BTreeMap;

use serde::Deserialize;

use crate::bounded::Table;
use crate::{Unusable, unusable};

/// The longest head that is read.
pub const MOST_HEAD_BYTES: u64 = 1 << 20;

/// The most tensors a file may name.
const MOST_TENSORS: usize = 4096;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Entry {
    dtype: String,
    shape: Vec<u64>,
    data_offsets: (u64, u64),
}

#[derive(Deserialize)]
#[serde(untagged)]
enum Named {
    Tensor(Entry),
    // `__metadata__`: texts, and not read.
    Said(#[allow(dead_code, reason = "taken so that the head parses, and never looked at")] BTreeMap<String, String>),
}

/// How a file writes a number.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Kind {
    /// The upper half of a 32-bit float.
    Upper,
    /// A 16-bit float of 5 bits' exponent.
    Half,
    /// A 32-bit float.
    Full,
}

/// A tensor, as it lies in the file.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Tensor {
    kind: Kind,
    at: usize,
    /// Its rows, 1 for a vector.
    pub rows: usize,
    /// The numbers of a row.
    pub columns: usize,
}

/// A weights' file, and where each of its tensors lies.
pub struct Weights {
    bytes: Vec<u8>,
    tensors: BTreeMap<String, Entry>,
    data: usize,
    taken: usize,
}

impl Weights {
    /// The file `bytes`, its head read and every stretch held against it.
    pub fn of(bytes: Vec<u8>) -> Result<Weights, Unusable> {
        let Some(head) = bytes.first_chunk::<8>().map(|b| u64::from_le_bytes(*b)) else {
            return unusable!("the weights' file is {} bytes long, too short to be one", bytes.len());
        };
        if head > MOST_HEAD_BYTES || head > (bytes.len() as u64).saturating_sub(8) {
            return unusable!("the weights' file says its head is {head} bytes long, of {}", bytes.len());
        }
        let data = 8 + head as usize;
        let Table(named): Table<Named, MOST_TENSORS> = serde_json::from_slice(&bytes[8..data])
            .map_err(|e| Unusable(format!("the head of the weights' file cannot be read: {e}")))?;
        let mut tensors = BTreeMap::new();
        for (name, what) in named {
            match what {
                Named::Tensor(t) => {
                    tensors.insert(name, t);
                }
                Named::Said(_) if name == "__metadata__" => {}
                Named::Said(_) => return unusable!("`{}` is no tensor", shown(&name)),
            }
        }
        // One after another, from the first byte to the last.
        let mut stretches: Vec<(u64, u64)> = tensors.values().map(|t| t.data_offsets).collect();
        stretches.sort_unstable();
        let mut end = 0u64;
        for (from, to) in stretches {
            if from != end || to < from {
                return unusable!("the weights' file has a hole or an overlap at byte {end} of its numbers");
            }
            end = to;
        }
        if end != (bytes.len() - data) as u64 {
            return unusable!("the weights' file has {} bytes of numbers, and names {end}", bytes.len() - data);
        }
        Ok(Weights {
            bytes,
            tensors,
            data,
            taken: 0,
        })
    }

    /// The tensor `name`, which has to have `rows` rows of `columns` numbers;
    /// of one row it is a vector in the file.
    pub fn take(&mut self, name: &str, rows: usize, columns: usize) -> Result<Tensor, Unusable> {
        let Some(t) = self.tensors.get(name) else {
            return unusable!("the weights' file has no `{name}`");
        };
        let due: &[u64] = if rows == 1 { &[columns as u64] } else { &[rows as u64, columns as u64] };
        let kind = match t.dtype.as_str() {
            "BF16" => Kind::Upper,
            "F16" => Kind::Half,
            "F32" => Kind::Full,
            other => return unusable!("`{name}` is of {}: BF16, F16 and F32 are read", shown(other)),
        };
        if t.shape != due {
            return unusable!("`{name}` is of {:?}, and {due:?} is due", t.shape);
        }
        let (from, to) = t.data_offsets;
        if to - from != (rows as u64).saturating_mul(columns as u64).saturating_mul(kind.bytes() as u64) {
            return unusable!("`{name}` takes {} bytes, not what its shape says", to - from);
        }
        self.taken += 1;
        // Inside the file: every stretch ends at or before its end.
        Ok(Tensor {
            kind,
            at: self.data + from as usize,
            rows,
            columns,
        })
    }

    /// The bytes, once every tensor the file names was taken and no more.
    pub fn done(self) -> Result<Vec<u8>, Unusable> {
        if self.taken != self.tensors.len() {
            return unusable!("the weights' file names {} tensors, and the model has {}", self.tensors.len(), self.taken);
        }
        Ok(self.bytes)
    }
}

impl Tensor {
    /// Rows `from..from + out.len() / columns` of it, widened into `out`.
    pub fn widen(&self, bytes: &[u8], from: usize, out: &mut [f32]) {
        let size = self.kind.bytes();
        let at = self.at + from * self.columns * size;
        let part = &bytes[at..at + out.len() * size];
        match self.kind {
            Kind::Upper => {
                for (x, b) in out.iter_mut().zip(part.chunks_exact(2)) {
                    *x = f32::from_bits(u32::from(u16::from_le_bytes([b[0], b[1]])) << 16);
                }
            }
            Kind::Half => {
                for (x, b) in out.iter_mut().zip(part.chunks_exact(2)) {
                    *x = half(u16::from_le_bytes([b[0], b[1]]));
                }
            }
            Kind::Full => {
                for (x, b) in out.iter_mut().zip(part.chunks_exact(4)) {
                    *x = f32::from_le_bytes([b[0], b[1], b[2], b[3]]);
                }
            }
        }
    }
}

impl Kind {
    fn bytes(self) -> usize {
        if self == Kind::Full { 4 } else { 2 }
    }
}

/// The 16-bit float `h`: its sign, 5 bits of exponent and 10 of fraction.
fn half(h: u16) -> f32 {
    let sign = u32::from(h & 0x8000) << 16;
    let rest = u32::from(h & 0x7fff);
    let size = match rest >> 10 {
        // Below the smallest normal one, in steps of 2^-24.
        0 => rest as f32 * f32::from_bits(0x3380_0000),
        31 => f32::from_bits(0x7f80_0000 | (rest & 0x3ff) << 13),
        _ => f32::from_bits((rest << 13) + (112 << 23)),
    };
    f32::from_bits(size.to_bits() | sign)
}

/// A name out of a file, in a message: short, and no control character.
pub(crate) fn shown(name: &str) -> String {
    name.chars().take(64).flat_map(char::escape_debug).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_half_float_is_what_it_says() {
        for (h, x) in [
            (0x0000, 0.0),
            (0x3c00, 1.0),
            (0xc000, -2.0),
            (0x3555, 0.333_251_95),
            (0x0001, 5.960_464_5e-8),
            (0x03ff, 6.097_555e-5),
            (0x0400, 6.103_515_6e-5),
            (0x7bff, 65504.0),
            (0x7c00, f32::INFINITY),
        ] {
            assert_eq!(half(h).to_bits(), f32::to_bits(x), "{h:#06x}");
        }
        assert!(half(0x7e00).is_nan());
    }
}
