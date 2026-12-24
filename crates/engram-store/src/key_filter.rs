//! A per-segment key filter: whether a paged segment may hold a key, answered
//! without reading a block (ledger L-2181).
//!
//! # The defect this closes
//!
//! A point read asks every sealed segment, newest first, until one holds the
//! key. A paged segment pruned a key only by its range, first key to greatest
//! (`PagedSegment::covering_block`), and the young segments a paged store
//! seals between its full compactions hold writes from across the id space,
//! so almost every key falls inside every young segment's range. A read of a
//! key only the compacted base holds fetched one block of each young segment
//! first and found nothing in it. On a loaded server (2026-11-09) the young segments
//! grew from 30 to 129 each hour; the bench volume ran at 94% utilisation on
//! 2,234 reads a second, and the server's block reads at about 25,000 a
//! second. `tests/a_point_read_touches_only_the_segments_that_hold_its_key.rs`
//! read a base-only key over forty young segments in 41 block reads.
//!
//! # The filter
//!
//! A split-block Bloom filter, the layout Parquet specifies: 256-bit blocks of
//! eight 32-bit words, one block chosen by the key's hash and one bit set in
//! each word, so a probe touches one cache line. At [`BITS_PER_KEY`] bits a
//! key, about one probe in a hundred of a key the segment does not hold says
//! "maybe", and costs the block read every probe cost before.
//!
//! The hash is FNV-1a over the key's bytes with a fixed offset basis, then
//! the 64-bit finaliser of MurmurHash3: pure Rust, fixed for every build, so a
//! filter written by one build is read by the next. A key crafted to collide
//! costs a block read, never a wrong answer.
//!
//! # What it is, and is not
//!
//! A cache over the keys a segment stores, not a secret: it is built over
//! each key's bytes exactly as the segment stores them, which hold no more
//! than the block itself, its index's first keys and its greatest key already
//! hold in the clear. At-rest encryption seals values, not keys; a key the
//! store hashes or keys before writing (a schema body, a constraint marker) is
//! filtered in that stored form. Every segment a writer produces builds its
//! own from the keys pushed into it, so a compaction that drops a row drops it
//! from the filter too: nothing carries a filter from a segment to the one
//! that replaces it.
//!
//! # Where it lives
//!
//! At the tail of the segment's sparse-index region, after the greatest key,
//! behind [`TAG`]. The region is read whole when the segment opens and is
//! covered by the index hash the footer carries (format 5), so the filter is
//! verified with it and costs no read of its own. A reader of format 5 that
//! predates the filter parses the handles and the greatest key and ignores
//! what follows them, so a file with a filter is read by it as before, and a
//! file without one — every file written before the filter, and every one past
//! [`MAX_KEYS`] — is probed by range alone, as before.
//!
//! The filter is held for as long as its segment is open, outside the block
//! cache: about 1.25 MB for a young segment of a million keys. What every open
//! segment's filter holds is [`crate::SEGMENT_FILTER_BYTES`].

/// Bits of filter per key. About a 1% false-positive rate for a split-block
/// filter.
pub(crate) const BITS_PER_KEY: u64 = 10;

/// The most keys a writer builds a filter for. A segment expected to hold more
/// — a large store's compacted base, which every read reaching it reads anyway
/// — carries none, so no one filter holds more than about 10 MB.
pub(crate) const MAX_KEYS: u64 = 8 << 20;

/// What opens the filter's bytes at the tail of the index region.
pub(crate) const TAG: [u8; 4] = *b"EKF1";

/// The salts of the split-block layout (Parquet's), one per word.
const SALT: [u32; 8] = [
    0x47b6_137b,
    0x4497_4d91,
    0x8824_ad5b,
    0xa2b7_289d,
    0x7054_95c7,
    0x2df1_424b,
    0x9efc_4947,
    0x5c6b_fb31,
];

/// A split-block Bloom filter over a segment's keys.
pub(crate) struct KeyFilter {
    /// Eight words a block.
    blocks: Box<[[u32; 8]]>,
}

/// The filter's hash of a key's stored bytes.
pub(crate) fn hash(key: &[u8]) -> u64 {
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    for &b in key {
        h ^= u64::from(b);
        h = h.wrapping_mul(0x0000_0100_0000_01b3);
    }
    h ^= h >> 33;
    h = h.wrapping_mul(0xff51_afd7_ed55_8ccd);
    h ^= h >> 33;
    h = h.wrapping_mul(0xc4ce_b9fe_1a85_ec53);
    h ^ (h >> 33)
}

std::thread_local! {
    /// The last key [`hash_once`] hashed on this thread, and its hash.
    static LAST: std::cell::RefCell<(Vec<u8>, u64)> = const { std::cell::RefCell::new((Vec::new(), 0)) };
}

/// [`hash`], once per key a point read asks of every segment: a read asks
/// each segment in turn, newest first, with the same key, so the hash is kept
/// for the next segment to ask and a key compared costs less than a key
/// hashed. Up to 129 segments' filters on a loaded server hashed the key 129 times.
pub(crate) fn hash_once(key: &[u8]) -> u64 {
    LAST.with(|last| {
        let mut last = last.borrow_mut();
        if last.0 != key {
            last.0.clear();
            last.0.extend_from_slice(key);
            last.1 = hash(key);
        }
        last.1
    })
}

fn mask(h: u64) -> [u32; 8] {
    let low = h as u32;
    let mut m = [0u32; 8];
    for (w, salt) in m.iter_mut().zip(SALT) {
        *w = 1u32 << (low.wrapping_mul(salt) >> 27);
    }
    m
}

impl KeyFilter {
    /// A filter sized for `keys` keys, holding none. `None` past
    /// [`MAX_KEYS`].
    pub(crate) fn for_keys(keys: u64) -> Option<KeyFilter> {
        if keys > MAX_KEYS {
            return None;
        }
        let blocks = keys.saturating_mul(BITS_PER_KEY).div_ceil(256).max(1);
        let blocks = usize::try_from(blocks).ok()?;
        Some(KeyFilter {
            blocks: vec![[0u32; 8]; blocks].into_boxed_slice(),
        })
    }

    fn block_of(&self, h: u64) -> usize {
        // `blocks` is at most MAX_KEYS * BITS_PER_KEY / 256, well inside u32.
        (((h >> 32) * self.blocks.len() as u64) >> 32) as usize
    }

    /// Record a key by its [`hash`].
    pub(crate) fn insert_hash(&mut self, h: u64) {
        let bi = self.block_of(h);
        let m = mask(h);
        for (w, bit) in self.blocks[bi].iter_mut().zip(m) {
            *w |= bit;
        }
    }

    /// Whether a key with this [`hash`] may be in the segment: `false` is
    /// certain, `true` is not.
    pub(crate) fn may_contain_hash(&self, h: u64) -> bool {
        let block = &self.blocks[self.block_of(h)];
        block.iter().zip(mask(h)).all(|(w, bit)| w & bit != 0)
    }

    /// [`KeyFilter::may_contain_hash`] of a key's stored bytes, hashed once
    /// per key on this thread however many segments ask ([`hash_once`]).
    pub(crate) fn may_contain(&self, key: &[u8]) -> bool {
        self.may_contain_hash(hash_once(key))
    }

    /// The bytes the filter holds.
    pub(crate) fn bytes(&self) -> u64 {
        (self.blocks.len() as u64).saturating_mul(32)
    }

    /// Append the filter as the index region carries it: [`TAG`], the block
    /// count (u32, little-endian), then each block's words, little-endian.
    pub(crate) fn encode(&self, out: &mut Vec<u8>) {
        out.extend_from_slice(&TAG);
        let n = u32::try_from(self.blocks.len()).expect("a filter is at most MAX_KEYS keys");
        out.extend_from_slice(&n.to_le_bytes());
        out.reserve(self.blocks.len() * 32);
        for block in self.blocks.iter() {
            for w in block {
                out.extend_from_slice(&w.to_le_bytes());
            }
        }
    }

    /// The filter at the start of `rest` — what follows the greatest key in
    /// the index region — or `None` when nothing there opens with [`TAG`]:
    /// a file written before the filter, or past [`MAX_KEYS`]. Bytes that open
    /// with the tag and do not hold a whole filter are corrupt; the index hash
    /// covers them, so a file reaches this only as its writer wrote it.
    pub(crate) fn decode(rest: &[u8]) -> Result<Option<KeyFilter>, crate::sst::SstError> {
        let Some(body) = rest.strip_prefix(&TAG) else {
            return Ok(None);
        };
        let corrupt = crate::sst::SstError::Corrupt {
            why: "the key filter at the tail of the index region",
        };
        let Some((n, words)) = body.split_first_chunk::<4>() else {
            return Err(corrupt);
        };
        let n = u32::from_le_bytes(*n) as usize;
        // The count is checked against the bytes before it sizes anything.
        if n == 0 || words.len() < n.saturating_mul(32) {
            return Err(corrupt);
        }
        let mut blocks = vec![[0u32; 8]; n].into_boxed_slice();
        for (block, bytes) in blocks.iter_mut().zip(words.chunks_exact(32)) {
            for (w, b) in block.iter_mut().zip(bytes.chunks_exact(4)) {
                *w = u32::from_le_bytes(b.try_into().expect("4 bytes"));
            }
        }
        Ok(Some(KeyFilter { blocks }))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_key_inserted_is_answered_maybe() {
        let mut f = KeyFilter::for_keys(10_000).expect("a filter");
        for i in 0..10_000u64 {
            f.insert_hash(hash(&i.to_be_bytes()));
        }
        assert!((0..10_000u64).all(|i| f.may_contain(&i.to_be_bytes())));
    }

    #[test]
    fn about_one_absent_key_in_a_hundred_is_answered_maybe() {
        let mut f = KeyFilter::for_keys(100_000).expect("a filter");
        for i in 0..100_000u64 {
            f.insert_hash(hash(&(i * 2).to_be_bytes()));
        }
        let maybes = (0..100_000u64).filter(|i| f.may_contain(&(i * 2 + 1).to_be_bytes())).count();
        assert!(maybes < 2_000, "{maybes} of 100,000 absent keys answered maybe");
    }

    #[test]
    fn a_filter_reads_back_as_it_was_written() {
        let mut f = KeyFilter::for_keys(1_000).expect("a filter");
        for i in 0..1_000u64 {
            f.insert_hash(hash(&i.to_le_bytes()));
        }
        let mut bytes = Vec::new();
        f.encode(&mut bytes);
        let back = KeyFilter::decode(&bytes).expect("decodes").expect("a filter");
        assert_eq!(back.blocks, f.blocks);
        assert!(KeyFilter::decode(b"").expect("decodes").is_none(), "nothing after the greatest key: no filter");
        assert!(KeyFilter::decode(b"XXXX").expect("decodes").is_none(), "another tag: no filter");
        assert!(KeyFilter::decode(&bytes[..bytes.len() - 1]).is_err(), "a short filter is corrupt");
    }

    #[test]
    fn a_key_hashed_once_hashes_as_it_would_each_time() {
        for k in [&b"a"[..], b"ab", b"a", b"", b"engram", b"engram", b"a"] {
            assert_eq!(hash_once(k), hash(k), "{k:?}");
        }
    }

    #[test]
    fn past_the_cap_no_filter_is_built() {
        assert!(KeyFilter::for_keys(MAX_KEYS).is_some());
        assert!(KeyFilter::for_keys(MAX_KEYS + 1).is_none());
    }

    #[test]
    fn the_hash_is_fixed_across_builds() {
        // A filter written by one build is read by the next: the hash must not
        // move. These are its values for three keys, computed independently
        // of this code from the definition in the module's doc.
        assert_eq!(hash(b""), 0xefd0_1f60_ba99_2926);
        assert_eq!(hash(b"engram"), 0x5015_d4c6_6088_f93d);
        assert_eq!(hash(&7u64.to_be_bytes()), 0x0c2e_5519_bedb_9721);
    }
}
