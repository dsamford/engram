//! What a column read that may still decline has read and not handed over yet
//! (ledger L-2722): each entry's key and value, in the order they were read.
//!
//! A label's read held its entries as two lists each, a key's and a value's:
//! 48 bytes of list and two allocations for some 17 bytes of an integer
//! column, in one list that was copied whole to twice its size as it grew.
//! What it told its caller it held was the 17. Here the entries stand one
//! behind another in pieces of at most [`PIECE`] bytes, a piece never moved or
//! grown once it is made, and [`HeldBack::bytes`] is what the pieces take.

/// The most bytes a piece takes, but for one made for a single larger key.
const PIECE: usize = 256 << 10;

/// The bytes the first piece takes. Each next takes as much as is held
/// already, up to [`PIECE`]: a read of a few entries holds a few hundred
/// bytes it does not use, and no read more than a piece.
const FIRST: usize = 1 << 10;

/// A value past this stands in an allocation of its own, so that one that
/// does not fit the piece in hand leaves no more than this of it unused.
const APART: usize = 4 << 10;

/// The entries, held in order until they are handed over
/// ([`HeldBack::hand_over`]) or let go of.
///
/// An entry is its key's length, its value's length, its key and its value:
/// no length is assumed of either. A value past [`APART`] stands in `apart`,
/// in the order of the entries.
#[derive(Debug, Default)]
pub(crate) struct HeldBack {
    pieces: Vec<Vec<u8>>,
    apart: Vec<Box<[u8]>>,
    /// What the pieces and the values apart take.
    taken: usize,
}

/// `n` as seven bits a byte, the lowest first, a set high bit saying another
/// follows.
fn put_len(out: &mut Vec<u8>, mut n: usize) {
    while n >= 0x80 {
        out.push((n & 0x7f) as u8 | 0x80);
        n >>= 7;
    }
    out.push(n as u8);
}

/// The bytes [`put_len`] writes for `n`.
fn len_of_len(n: usize) -> usize {
    let bits = usize::BITS - n.leading_zeros();
    bits.max(1).div_ceil(7) as usize
}

/// The length written at `at`, which it moves past it.
fn take_len(piece: &[u8], at: &mut usize) -> usize {
    let (mut n, mut shift) = (0usize, 0u32);
    loop {
        let b = piece[*at];
        *at += 1;
        n |= usize::from(b & 0x7f) << shift;
        if b & 0x80 == 0 {
            return n;
        }
        shift += 7;
    }
}

impl HeldBack {
    /// Hold `key` and `value` behind the entries held already.
    pub(crate) fn push(&mut self, key: &[u8], value: &[u8]) {
        let within = if value.len() > APART { 0 } else { value.len() };
        let need = len_of_len(key.len()) + len_of_len(value.len()) + key.len() + within;
        if self.pieces.last().is_none_or(|p| p.capacity() - p.len() < need) {
            let piece = Vec::with_capacity(self.taken.clamp(FIRST, PIECE).max(need));
            self.taken += piece.capacity();
            self.pieces.push(piece);
        }
        let piece = self.pieces.last_mut().expect("a piece with room was just made sure of");
        put_len(piece, key.len());
        put_len(piece, value.len());
        piece.extend_from_slice(key);
        if value.len() > APART {
            self.taken += value.len();
            self.apart.push(Box::from(value));
        } else {
            piece.extend_from_slice(value);
        }
    }

    /// The bytes held: every piece whole, its unused room with it, the values
    /// apart, and the two lists of them.
    pub(crate) fn bytes(&self) -> u64 {
        let lists = self.pieces.capacity() * std::mem::size_of::<Vec<u8>>()
            + self.apart.capacity() * std::mem::size_of::<Box<[u8]>>();
        (self.taken + lists) as u64
    }

    /// Hand every entry to `f`, in the order they were held, each piece let
    /// go of once its last is handed over.
    pub(crate) fn hand_over(self, f: &mut dyn FnMut(&[u8], &[u8])) {
        let mut apart = self.apart.into_iter();
        for piece in self.pieces {
            let mut at = 0;
            while at < piece.len() {
                let key_len = take_len(&piece, &mut at);
                let value_len = take_len(&piece, &mut at);
                let key = &piece[at..at + key_len];
                at += key_len;
                if value_len > APART {
                    let value = apart.next().expect("a value past the bound stands apart");
                    f(key, &value);
                } else {
                    f(key, &piece[at..at + value_len]);
                    at += value_len;
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// `n` bytes no other entry of `seed` holds in the same places.
    fn bytes(n: usize, seed: usize) -> Vec<u8> {
        (0..n).map(|i| (i.wrapping_mul(31) + seed.wrapping_mul(7)) as u8).collect()
    }

    fn handed(held: HeldBack) -> Vec<(Vec<u8>, Vec<u8>)> {
        let mut out = Vec::new();
        held.hand_over(&mut |k, v| out.push((k.to_vec(), v.to_vec())));
        out
    }

    /// What the allocations of `held` take, asked of each.
    fn allocated(held: &HeldBack) -> u64 {
        let pieces: usize = held.pieces.iter().map(Vec::capacity).sum();
        let apart: usize = held.apart.iter().map(|v| v.len()).sum();
        let lists = held.pieces.capacity() * 24 + held.apart.capacity() * 16;
        (pieces + apart + lists) as u64
    }

    #[test]
    fn entries_of_every_length_come_back_in_order_and_whole() {
        let lengths = [0, 1, 9, 127, 128, 129, APART - 1, APART, APART + 1, 16_383, 16_384, PIECE - 1, PIECE, 3 * PIECE];
        let mut held = HeldBack::default();
        let mut want = Vec::new();
        for round in 0..40 {
            for (i, &value) in lengths.iter().enumerate() {
                // Keys of different lengths side by side, one of none, and
                // one longer than a piece.
                let key = if round == 7 && i == 3 { PIECE + 5 } else { [8, 0, 200, 8, 33][(round + i) % 5] };
                let entry = (bytes(key, round * 100 + i), bytes(value, round * 100 + i + 1));
                held.push(&entry.0, &entry.1);
                want.push(entry);
            }
        }
        let got = handed(held);
        assert_eq!(got.len(), want.len(), "as many entries as were held");
        let differs = got.iter().zip(&want).position(|(g, w)| g != w);
        assert_eq!(differs, None, "the first entry that did not come back as it was held");
    }

    #[test]
    fn what_it_says_it_holds_is_what_its_allocations_take() {
        for value in [0, 9, 45, 1_000, APART, APART + 1, 60_000] {
            let mut held = HeldBack::default();
            assert_eq!(held.bytes(), 0, "nothing held takes nothing");
            for i in 0..(2_000_000 / (value + 60)).min(3_000) {
                held.push(&(i as u64).to_be_bytes(), &bytes(value, i));
                assert_eq!(held.bytes(), allocated(&held), "after {} entries of {value} bytes", i + 1);
            }
        }
    }

    #[test]
    fn it_grows_by_pieces_and_leaves_little_of_them_unused() {
        for value in [0usize, 9, 45, 1_000, APART] {
            let mut held = HeldBack::default();
            let n = 12_000_000 / (value + 60);
            let of = vec![0; value];
            for i in 0..n {
                held.push(&(i as u64).to_be_bytes(), &of);
            }
            let largest = held.pieces.iter().map(Vec::capacity).max().unwrap_or(0);
            assert!(largest <= PIECE, "a piece of {largest} bytes for entries of {value}: it grew as one list grows");
            let entries = n * (8 + value + 1 + len_of_len(value));
            // The last piece's room, a fiftieth of the pieces before it, and
            // the lists.
            let most = entries + entries / 50 + PIECE + (16 << 10);
            assert!(
                held.bytes() <= most as u64,
                "{n} entries of {value} bytes take {} bytes, more than {most}",
                held.bytes()
            );
        }
    }

    #[test]
    fn a_few_entries_take_no_whole_piece() {
        let mut held = HeldBack::default();
        for i in 0..20u64 {
            held.push(&i.to_be_bytes(), &[0; 9]);
        }
        assert!(held.bytes() <= 2 << 10, "twenty small entries take {} bytes", held.bytes());
    }
}
