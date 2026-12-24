//! Vectors encrypted before they reach Engram, measured: how many of a
//! plaintext's nearest neighbours Engram's vector index still finds among the
//! ciphertexts of a scale-and-perturb scheme, across the scheme's noise `β`,
//! and what those ciphertexts give away (remediation plan D17).
//!
//! # The scheme, modelled
//!
//! Scale-and-perturb (Fuchsbauer, Ghosal, Hauke and O'Neill, *Approximate
//! Distance-Comparison-Preserving Symmetric Encryption*, SCN 2022) encrypts a
//! vector `m` under a key holding a secret scale `s` as `c = s·m + λ`, where
//! `λ` is drawn uniformly from the ball of radius `s·β/4` with coins derived
//! from the key and a nonce kept beside the ciphertext. It is
//! `β`-distance-comparison-preserving: whenever `d(x, y) < d(x, z) − β`, also
//! `d(c_x, c_y) < d(c_x, c_z)`. A nearest-neighbour index over the
//! ciphertexts therefore answers about the plaintexts, to within `β`.
//!
//! The key here also moves the components before the scale ([`KeyForm`]):
//! by a secret permutation, or by a secret dense rotation, an orthogonal
//! matrix drawn from the key. Scale alone does not tell two keys apart:
//! cosine ignores it, and between unit vectors so does the order of
//! euclidean distances, so a query encrypted under one scale-only key finds
//! its true neighbours among another's ciphertexts (measured: every one of
//! them, at `β = 0`). A permutation or a rotation changes no distance and no
//! cosine within one key, and between two keys it leaves a misrouted query
//! almost none of its neighbours: about what a query that asks something
//! else finds, and for some pairs of permuted keys a few more, as much as
//! one permutation read through the other happens to line up of the
//! components' shared structure (measured on the test's corpus, four pairs
//! of keys: 0.5, 1, 1.25 and 6.75 neighbours in a hundred, where chance is
//! 1). [`KeyForm::Scale`] measures the scheme on its scale alone.
//!
//! The model draws `λ` in the plaintext's frame and moves it with the
//! vector: `c = s·K·m + K·λ`, the scheme's `s·m + λ` moved by `K`. The ball
//! is isotropic and `K` orthogonal, so `K·λ` is as uniform in it as `λ`, and
//! the ciphertexts are distributed as the scheme's are. Two forms of key
//! drawn from one seed then give ciphertexts that are orthogonal images of
//! each other, noise and all, so a figure that differs between them differs
//! by the key alone.
//!
//! That separates two keys against an accident, not necessarily against
//! whoever reads both tenants' stored vectors. Two such observers are
//! measured, neither holding any plaintext:
//!
//! - **the component observer** (`by_components`). A permutation moves each
//!   component's statistics without changing them, so when the two tenants'
//!   vectors come from one model, matching every component's variance and
//!   covariances across the two sets restores the order, and the misrouted
//!   query, reordered by the match, finds its neighbours again. A rotation
//!   mixes every component into every other, and leaves no component's
//!   statistics to match;
//! - **the eigenvector observer** (`by_eigenvectors`, then `by_neighbours`).
//!   Any key that moves the components by an orthogonal matrix, a
//!   permutation or a rotation, carries the covariance's eigenvectors along
//!   with the vectors, so lining up the two sets' eigenvectors, largest
//!   eigenvalue to largest, and reading each axis's direction from the set's
//!   mean or third moment along it, relates the two keys. That pairing is
//!   right only on axes whose variance stands clear of their neighbours', so
//!   the observer then refines it: it pairs vectors of the two sets that are
//!   each other's nearest under its map, and takes the rotation that best
//!   carries those pairs onto each other, each weighted by how far it stands
//!   above the other vectors its two lie near, as its next map, until the
//!   pairs stop changing. Neither step reads anything a rotation changes and a
//!   permutation does not, and the two forms of one seed give it the same
//!   vectors, noise and all, so it finds the same against both, to rounding.
//!
//! The permutation is the eigenvector observer's control. Where its refined
//! map does not recover the permutation, which the component observer does,
//! it is the weaker attack, and what it fails to find against the rotation
//! shows only that, not that the rotation holds against a stronger one
//! ([`Report::control`]). Where it does recover it, what it finds against
//! the rotation is what the rotation keeps from it. What it does find
//! against the rotation leaks either way, so the control reports it beside
//! the permutation's figure ([`Control::rotation_recovered`]).
//!
//! This is a MODEL of the scheme's geometry, not an implementation to encrypt
//! with: its coins come from SplitMix64, seeded so that a run is
//! reproducible, and nothing in it is a pseudorandom function. Encryption is
//! the application's; Engram receives the ciphertexts as lists of numbers,
//! and what this module measures is what Engram's index does with them.
//!
//! # The corpus
//!
//! Every vector is normalised to unit length first, as embedding models emit
//! them for cosine. `β` is then in the units of the unit sphere, whose
//! distances run from 0 to 2, and the plaintext's cosine order is its
//! euclidean order — the order the scheme preserves — so one ground truth
//! serves both metrics. The truth is the exact top `k` by cosine over the
//! PLAINTEXT, in `f64`, computed here with no engine call; ties go to the
//! smaller row. [`Corpus::stand_in`] is vecrecall's `lowrank` corpus
//! (intrinsic dimension `rank` through one fixed random map, plus 5%
//! isotropic noise), normalised; [`Corpus::articles`] stores each of a
//! low-rank set's directions, moved by one direction they all share, as
//! several nearby paragraphs, as a real corpus stores a document's passages;
//! [`Corpus::from_jsonl`] reads a real one.
//!
//! # What is measured, at each `β`
//!
//! Each key form is measured at each `β`. Each loads the ciphertexts into a
//! graph of their own, under a cosine index and a euclidean index over the
//! same property, and asks every query, encrypted under the same key
//! ([`Recalls`]):
//!
//! - **`cosine_ann`**: the HNSW, with the crossover set to 0 so the
//!   approximate arm answers; a query the plan reports as answered otherwise
//!   is a failure of the run;
//! - **`cosine_exact`**: the exhaustive cosine scan, which shows the scheme's
//!   loss apart from the index's;
//! - **`euclidean_exact`**: the exhaustive euclidean scan, the distance the
//!   scheme's guarantee is stated in. The HNSW measures cosine only, so if
//!   cosine kept fewer neighbours than this the approximate arm would need a
//!   euclidean metric of its own (D17: "an L2 metric only if cosine
//!   degrades"). [`Report::cosine_degrades`] is that verdict;
//! - **`index`**: the HNSW's answers against the exhaustive cosine scan's
//!   over the same ciphertexts, the index's own loss on these vectors.
//!
//! Beside them ([`BetaRow`]):
//!
//! - **`other_key`**: every query encrypted under ANOTHER key, against the
//!   exhaustive cosine scan, which is what a query routed to another tenant's
//!   vectors finds. It is reported beside `k / n` ([`Report::chance`]) and
//!   beside what a query that asks something else finds
//!   ([`Report::unrelated`]): how many of a query's true neighbours are a
//!   random direction's;
//! - **`by_components`**, **`by_eigenvectors`** and **`by_neighbours`**
//!   ([`Observed`]): the misrouted queries again, after an observer who reads
//!   both tenants' stored vectors, and holds no plaintext, maps them into the
//!   corpus key's frame. The corpus key's vectors are the corpus's first half
//!   and the other tenant's are its second half under the other key, so the
//!   two sets share no vector, as two tenants' documents would not; in a
//!   corpus of documents' passages, such as a sample of Wikipedia's
//!   paragraphs, they share documents, as two tenants storing passages on
//!   the same subjects do. Each observer's `recall` is the mapped queries'
//!   recall by the exhaustive cosine scan; its `components` the share of the
//!   ciphertext's components its map rebuilds, those whose row of the map
//!   lies within cosine 0.9 of the row of the map the two keys define; and
//!   its `carried` the mean cosine between each of the other tenant's
//!   vectors taken by its map and taken by the keys' map. Each is one
//!   attack, so it shows what such an observer recovers at least, not at
//!   most.
//!
//!   The component observer's signature of a component is its variance and
//!   the magnitudes of its covariances with the others, largest first,
//!   divided by the set's total variance to take the scale out; the
//!   components are matched across the two sets by the assignment of least
//!   total difference between signatures, and the match is then refined by
//!   comparing the covariances themselves, signed, read in the order it
//!   gives.
//!
//!   The eigenvector observer pairs each set's covariance eigenvectors in
//!   the order of their eigenvalues. An eigenvector's sign is arbitrary, so
//!   for each pair it reads the sign from the set's mean along the axis,
//!   standardised, or from the third moment along it, whichever the two sets
//!   show more clearly against its sampling error (`1/√n` for the mean,
//!   `√(6/n)` for the skewness, `n` the smaller set). Its map takes each of
//!   the other tenant's axes to the corpus key's axis it is paired with
//!   (`by_eigenvectors`). It then refines that map: in each set's 256 axes
//!   of largest variance (all of them in fewer components) it pairs the
//!   vectors that are each other's nearest under the map, takes the rotation
//!   that carries the pairs onto each other most closely as the next map,
//!   each pair weighted by its margin, how far its score stands above the
//!   tenth best score of either of its two vectors against the other set,
//!   and stops when the pairs stop changing; where it could not read the
//!   sign of one of its largest axes clearly it starts from each choice of
//!   those signs, runs every start 4 passes and the half that pair the most
//!   on to 8, halving them again as it doubles their passes, and keeps the
//!   map that ends with the most pairs (`by_neighbours`). The control reads
//!   the refined map;
//! - **`starts`**: how many starts that refinement searched. A search of one
//!   start is never cut, so its figure is what that start, run to the end,
//!   gives; in a search of more, a start that lines up only after it is
//!   dropped is lost, and the figure can be below what every start run to
//!   the end finds;
//! - **`by_reference`** ([`Decrypted`]): the same eigenvector observer, paired
//!   and refined, when its second set is not another tenant's vectors but
//!   embeddings of its own from the same model, in the clear: the corpus's
//!   second half, unkeyed. Its map takes the corpus key's stored vectors (the
//!   first half) into the frame of its own embeddings, and the figure is the
//!   mean cosine between each stored vector so taken and its plaintext, with
//!   the starts its refinement searched beside it. An observer of one
//!   tenant's vectors needs no second tenant where the model is public;
//! - **`recovered`**: the known-plaintext attack, for each pair count `p`.
//!   Given the first `p` rows' plaintexts and ciphertexts, a ridge regression
//!   maps the next ciphertexts back (at most 500 of them), and
//!   the mean cosine between each recovered vector and its true plaintext is
//!   reported. A key that acts linearly, as a scale, a permutation or a
//!   rotation does, falls to it.
//!
//! The four recalls are measured once over the plaintext as the baseline.
//! Recall is `|engine ∩ truth| / k`, averaged over the queries. Nothing is
//! timed: recall is a property of the corpus, the key and the index, not of
//! the machine, so a document of it carries no rig.

use std::collections::{BTreeMap, BTreeSet};
use std::io::BufRead;

use engram_cypher::json::from_json;
use engram_cypher::{Value, parse_any};
use engram_graph::{Graph, VectorArm, run_stmt};
use engram_key::{Namespace, Realm};
use engram_store::Store;

/// The cosine index every graph declares.
const COSINE: &str = "vc";
/// The euclidean index over the same vectors.
const EUCLIDEAN: &str = "ve";
/// Their DDL. Each index has a label of its own and every node carries both,
/// so the two indexes hold the same vectors.
const INDEX_DDL: [&str; 2] = [
    "CREATE VECTOR INDEX vc FOR (v:V) ON v.e",
    "CREATE VECTOR INDEX ve FOR (w:W) ON w.e \
     OPTIONS {indexConfig: {`vector.similarity_function`: 'euclidean'}}",
];

/// How far the exhaustive cosine scan's recall may fall below the exhaustive
/// euclidean scan's, at any `β`, before cosine is said to degrade: a tenth of
/// a neighbour in ten, above the run-to-run difference a change of corpus
/// makes between two metrics that rank the plaintext identically.
pub const COSINE_GAP_TOLERANCE: f64 = 0.01;

/// The rows a known-plaintext recovery is scored over, at most: the ones
/// after the known pairs. The mean settles long before, and each row costs a
/// pass over the pairs.
const RECOVERED_ROWS: usize = 500;

/// The recovery's ridge, relative to the mean squared length of a known
/// ciphertext: enough to keep the regression solvable when the pairs
/// outnumber the dimensions, too little to bias it otherwise.
const RIDGE: f64 = 1e-6;

/// How many times the observer's match of two keys' components is refined
/// by the covariances read in its own order, at most. On the 384-component
/// stand-in the book quotes, no pass after the first changed it at any `β`.
const REFINEMENTS: usize = 8;

/// How many of each set's axes of largest variance the eigenvector
/// observer's refinement works in, at most (all of them in fewer
/// components). The noise is spread evenly over every axis and the corpus's
/// variance is not, so the axes of most variance hold most of the corpus and
/// least of the noise. On the public 1,024-component corpus the Encryption
/// page quotes (BGE-M3 over Wikipedia), 256 hold 85% of its variance. In a
/// trial of this refinement there, before its fit weighted the pairs by
/// their margins ([`MARGIN_RANK`]), written in numpy with noise of its own,
/// at `β = 2`, refining in 256 kept more of
/// a misrouted query's neighbours than refining in 64, 128, 192, 384, 512 or
/// every one of the 1,024: 0.73 of them, against 0.53, 0.65, 0.71, 0.33,
/// 0.16 and 0.10, where the query's own key found 0.80.
const REFINED_AXES: usize = 256;

/// How many of the axes of largest variance the eigenvector observer's
/// refinement searches the signs of, where the pairing could not read them.
const SIGNED_AXES: usize = 8;

/// How many standard errors a pair's mean or skew must stand from zero for
/// the pairing's reading of its sign to stand without a search.
const SIGN_CLEAR: f64 = 3.0;

/// How many unclear signs the refinement searches at most, the least clear
/// first: every choice of them is a start, 16 at most, and the search halves
/// them as they run ([`FIRST_CUT`]). Four comes from a trial written in
/// numpy, over a corpus of articles of 32 components that numpy generated
/// and this module does not: on its 24 seeds at `β = 0`, searching the four
/// least clear of the eight largest axes found from 0.965 to 0.992 of the
/// misrouted queries' neighbours on every seed; the signs as read, on 5 of
/// the first 12, and flipping one sign at a time, on 11 of them.
///
/// This module's own corpus of that shape is harder. In a replica of this
/// search written in numpy, over 24 seeds of
/// `Corpus::articles(1000, 32, 8, 10, seed, 40)` at `β = 0` with every start
/// run to [`REFINE_PASSES`], searching the four found from 0.540 to 0.990 of
/// the misrouted queries' neighbours with the pairs weighted alike, and from
/// 0.547 to 0.988 with them weighted by their margins ([`MARGIN_RANK`]): 0.96
/// or more on 19 of the seeds and on 20, where the signs as read did on 7
/// and on 8. What the halving gives up against that full search is in
/// [`FIRST_CUT`]'s trial.
const SIGN_SEARCH: usize = 4;

/// How many times the eigenvector observer's refinement pairs the two sets'
/// vectors from one start, at most; it stops sooner when a pass pairs the
/// same vectors as the one before. On the 1,024-component corpus at `β` up
/// to 2 that took from 12 to 25 passes, with every pair weighted alike.
///
/// Some starts line up later. On 24 seeded corpora of articles of 4,000
/// vectors of 128 components (`β` 0, 0.5 and 2), run to 64 passes, 12 of the
/// weighted fit's starts lined up only between their 30th and 64th passes
/// (2 of the unweighted fit's). A search that ran to 64 in place of 30 ended
/// with a figure at most 0.015 from this one's on every one of them: the
/// halving had dropped those starts before the cap ([`FIRST_CUT`]). The cap
/// costs little only because of that: cuts that kept such starts would meet
/// it again, so a change to what the cuts rank starts by is measured with
/// the search run to 64 passes against the search run to this cap.
const REFINE_PASSES: usize = 30;

/// How many passes every start of the eigenvector observer's sign search
/// makes before the search first keeps only the half of its starts that
/// pair the most vectors. Each later cut comes after twice as many passes as
/// the one before, until one start is left or the next cut would be past
/// [`REFINE_PASSES`]; a search of one start is never cut.
///
/// Where the refinement does not settle, on a corpus with nothing to line
/// up such as the stand-in, every start would otherwise run to the cap: 16
/// starts of 30 passes each are 480 passes over the two sets. The cuts at 4,
/// 8 and 16 bound them at 156 (16 × 4 + 8 × 4 + 4 × 8 + 2 × 14), the pass
/// that finds the pairs unchanged included. A start that lines up only after
/// it was dropped is lost. In a trial written in numpy on 145 seeded corpora
/// of articles ([`Corpus::articles`], 1,000 to 4,000 vectors of 32 to 128
/// components, at `β` 0 to 2: searches of 2 to 16 starts), the bounded
/// search ended with as many pairs as every start run to the cap finds in
/// 99, within 0.96 of them in 33 more, and with fewer in 13, the fewest 0.30
/// of them. Where `β` is 2 on 4,000 vectors of 128 components, the start
/// that lines up has paired no more vectors by its 16th pass than the starts
/// that do not, though more of its pairs are passages of one article (62 to
/// 81 at its 4th pass, where no other start's had more than 51), and the
/// cuts drop it: in 3 of those 8 corpora a start lined up and the search
/// kept another.
///
/// The two forms of key give the search the same vectors, so it drops the
/// same starts under both, and the control never passes for one form and
/// misses for the other. It does not see the loss, though: it passes
/// wherever the start kept still clears its bar ([`CONTROL_SHARE`]), and the
/// figure against the rotation is then the bounded search's, which can be
/// below what every start run to the cap finds. Its figure, like every
/// observer's, is what such a reader recovers at least. A row says how many
/// starts each search made ([`BetaRow::starts`]); a search of one start lost
/// nothing.
const FIRST_CUT: usize = 4;

/// How far down each vector's list of its best scores against the other set
/// the eigenvector observer's refinement reads the score a pair must stand
/// above. A pair's weight in the fit is its margin: how far its score stands
/// above the tenth best score of either of its two vectors, whichever is
/// higher ([`mutual_nearest`], [`Start::pass`]).
///
/// Not the second best: in a corpus of documents a passage's second nearest
/// in the other set is, once the map is near enough, another passage of its
/// own document, so a pair of passages of one document stands little above
/// it. In a trial written in numpy over two of this module's corpora of
/// articles (4,000 vectors of 128 components), while a start was lining up
/// under the unweighted fit, a pair's margin over its second best told the
/// pairs of one article from the others no better than chance (the chance
/// that such a pair stood above another pair: 0.40 to 0.63), and its margin
/// over its tenth best told them apart (0.62 to 0.90).
///
/// Weighted so, more starts line up, more than half their pairs passages of
/// one article. On 109 seeded corpora of articles (1,000 vectors of 32
/// components, and 2,000 of 32 and of 64, `β` 0 to 2), 425 of 1,244 starts
/// lined up where 325 did unweighted, and the bounded search kept one that
/// lined up in 94 of the 95 corpora where any did, where unweighted it kept
/// one in 83 of 91; the map it kept found 0.725 of the misrouted queries'
/// neighbours on average, the unweighted fit's 0.676. On the same 109,
/// reading the fifth, twentieth or fortieth best in place of the tenth kept
/// one in 89 of 93, 91 of 93 and 90 of 91. On 24 corpora of 4,000 vectors of
/// 128 components (`β` 0, 0.5 and 2), 133 of 336 starts lined up by their
/// 30th pass where 79 did, in 20 corpora where 17 did, but the search kept
/// one in 16 either way ([`FIRST_CUT`]); on 6 of 10,000 vectors of 256
/// components, it kept one in all 3 at `β = 0`, where unweighted it kept one
/// in 2, and in none at `β = 2` either way.
///
/// It does not settle sooner. Where nothing lines up, a weighted start's
/// pairs keep changing and it runs until the search cuts it, so over those
/// trials a search made 5 to 6% more passes on average (102 against 96 on
/// the 109 corpora, 126 against 121 on the 24 of 4,000), within the same
/// bound.
const MARGIN_RANK: usize = 10;

/// How close a row of an observer's map must lie to the same row of the map
/// the two keys define, as a cosine, for the component to count as rebuilt.
/// A permutation's rows are either right (1) or wrong (0), so for the
/// component observer it counts exactly the components placed.
const REBUILT: f64 = 0.9;

/// The eigenvector observer's control: it recovers the permutation where the
/// misrouted queries, mapped by it, find at least this share of what the
/// corpus's own key finds, the bar the component observer clears against a
/// permutation. Both are counted above what an answer to another question
/// finds ([`Control::floor`]), which an observer that recovered nothing finds
/// too.
pub const CONTROL_SHARE: f64 = 0.8;

/// How many times what an answer to another question finds
/// ([`Control::floor`]) a key's own queries must find before an observer has
/// neighbours of theirs to recover. Nearer that floor, the bar of
/// [`CONTROL_SHARE`] lies within what such an answer finds by luck, and the
/// control neither passes nor fails: encrecall on `lowrank:2000:16:3:4` at
/// `β = 4096`, where chance is 0.005 and an unrelated query finds 0.01,
/// found the own key's queries finding 0.002 of their neighbours and the
/// observer's map, which recovered nothing, 0.008.
pub const CONTROL_CLEAR: f64 = 5.0;

/// The first nonce a query is encrypted under; the corpus's rows take the
/// nonces below it, so no query shares a row's coins.
const QUERY_NONCE: u64 = 1 << 40;

/// SplitMix64's increment, the golden-ratio gamma.
const GOLDEN: u64 = 0x9E37_79B9_7F4A_7C15;
/// Salt for a low-rank corpus's map stream, vecrecall's included: ASCII
/// `LOWRANK!`.
const MAP_SALT: u64 = 0x4C4F_5752_414E_4B21;
/// Salt for a corpus's query stream, vecrecall's included: ASCII `QUERIES!`.
const QUERY_SALT: u64 = 0x5155_4552_4945_5321;
/// Salt for a key's secrets: ASCII `SAPKEY!!`.
const KEY_SALT: u64 = 0x5341_504B_4559_2121;
/// Salt for an encryption's coins: ASCII `PERTURB!`.
const NOISE_SALT: u64 = 0x5045_5254_5552_4221;
/// Salt for the other key a misrouted query is encrypted under: ASCII
/// `OTHERKEY`.
const OTHER_SALT: u64 = 0x4F54_4845_524B_4559;
/// Salt for the unrelated queries' directions: ASCII `RANDOMQ!`.
const UNRELATED_SALT: u64 = 0x5241_4E44_4F4D_5121;
/// Isotropic noise on a low-rank corpus, relative to a component's range.
const LOWRANK_NOISE: f64 = 0.05;
/// Salt for an articles corpus's stream: ASCII `ARTICLES`.
const ARTICLE_SALT: u64 = 0x4152_5449_434C_4553;
/// The direction every article of an articles corpus shares: each of its
/// components uniform in this much either side of zero, against an
/// article's own direction, whose components a low-rank set draws within
/// about one either side.
const ARTICLE_SHARED: f64 = 0.5;
/// How far a paragraph lies from its article's unit direction: the length of
/// its isotropic jitter, on average. It is small against the spread of the
/// articles' directions, so a paragraph's nearest neighbour is another
/// paragraph of its own article, as a real corpus's passages of one document
/// lie nearer each other than other documents' do.
const ARTICLE_JITTER: f64 = 0.1;

/// SplitMix64's output function: the golden gamma added, then the finaliser.
fn splitmix(mut z: u64) -> u64 {
    z = z.wrapping_add(GOLDEN);
    z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
    z ^ (z >> 31)
}

/// The SplitMix64 stream over [`splitmix`], drawn as vecrecall draws it.
struct Stream(u64);

impl Stream {
    fn next_u64(&mut self) -> u64 {
        let r = splitmix(self.0);
        self.0 = self.0.wrapping_add(GOLDEN);
        r
    }

    /// Uniform in [0, 1).
    fn unit(&mut self) -> f64 {
        (self.next_u64() >> 11) as f64 / (1u64 << 53) as f64
    }

    /// Uniform in [-1, 1).
    fn uniform(&mut self) -> f64 {
        self.unit() * 2.0 - 1.0
    }

    /// Standard normal, by Box and Muller; `1 - unit` keeps the logarithm off
    /// zero.
    fn normal(&mut self) -> f64 {
        let (u1, u2) = (1.0 - self.unit(), self.unit());
        (-2.0 * u1.ln()).sqrt() * (std::f64::consts::TAU * u2).cos()
    }
}

fn dot(a: &[f64], b: &[f64]) -> f64 {
    a.iter().zip(b).map(|(x, y)| x * y).sum()
}

fn norm(v: &[f64]) -> f64 {
    dot(v, v).sqrt()
}

/// The cosine of two vectors; 0 when either has no length.
fn cosine(a: &[f64], b: &[f64]) -> f64 {
    let n = norm(a) * norm(b);
    if n > 0.0 { dot(a, b) / n } else { 0.0 }
}

/// Vectors, flat, `dim` apart. Row `i` is the node `{i: i}`.
#[derive(Debug, Clone, PartialEq)]
pub struct Vectors {
    /// Components per vector.
    pub dim: usize,
    /// Every vector's components, one after another.
    pub data: Vec<f64>,
}

impl Vectors {
    /// How many vectors there are.
    #[must_use]
    pub fn len(&self) -> usize {
        self.data.len().checked_div(self.dim).unwrap_or(0)
    }

    /// Whether there are none.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Vector `i`.
    #[must_use]
    pub fn row(&self, i: usize) -> &[f64] {
        &self.data[i * self.dim..(i + 1) * self.dim]
    }

    /// Rows `from` to `to`, not including `to`, as vectors of their own.
    fn rows(&self, from: usize, to: usize) -> Vectors {
        Vectors {
            dim: self.dim,
            data: self.data[from * self.dim..to * self.dim].to_vec(),
        }
    }

    /// Every row scaled to unit length. A zero row has no direction and is
    /// refused, naming it: the engine would skip it, and the truth would
    /// score the index for missing a vector it never held.
    fn normalised(mut self) -> Result<Vectors, String> {
        let dim = self.dim;
        for (i, row) in self.data.chunks_mut(dim.max(1)).enumerate() {
            let n = norm(row);
            if !(n.is_finite() && n > 0.0) {
                return Err(format!("row {i} has no direction (its length is {n})"));
            }
            for x in row.iter_mut() {
                *x /= n;
            }
        }
        Ok(self)
    }
}

/// `n` vectors of intrinsic dimension `rank` in `dim` components, not
/// normalised: vecrecall's `lowrank` corpus, which vecrecall draws by calling
/// this. Row `i` is `A z_i / sqrt(rank) + 5% e_i`, with `z_i` uniform in
/// [-1,1)^rank and `e_i` uniform in [-1,1)^dim from the `latent` stream, and
/// `A` one `dim x rank` matrix uniform in [-1,1) from `seed`'s map stream,
/// which a corpus and its queries share. The queries' latent stream is
/// [`query_seed`]`(seed)`.
#[must_use]
pub fn lowrank(n: usize, dim: usize, rank: usize, seed: u64, latent: u64) -> Vectors {
    let mut m = Stream(splitmix(seed ^ MAP_SALT));
    let map: Vec<f64> = (0..dim * rank).map(|_| m.uniform()).collect();
    let mut s = Stream(latent);
    let scale = 1.0 / (rank as f64).sqrt();
    let mut data = Vec::with_capacity(n * dim);
    for _ in 0..n {
        let z: Vec<f64> = (0..rank).map(|_| s.uniform()).collect();
        for j in 0..dim {
            let x = dot(&map[j * rank..(j + 1) * rank], &z) * scale;
            data.push(x + LOWRANK_NOISE * s.uniform());
        }
    }
    Vectors { dim, data }
}

/// The latent stream a seeded corpus's held-out queries are drawn from,
/// another than the corpus's own, so that no query is one of its vectors;
/// vecrecall's queries are drawn from it too.
#[must_use]
pub fn query_seed(seed: u64) -> u64 {
    splitmix(seed ^ QUERY_SALT)
}

/// A corpus: the vectors indexed, and the queries asked of them, all of unit
/// length.
#[derive(Debug, Clone, PartialEq)]
pub struct Corpus {
    /// The indexed vectors; row `i` is the node `{i: i}`.
    pub base: Vectors,
    /// The held-out queries, none of them indexed.
    pub queries: Vectors,
    /// What the corpus is, for a document: `lowrank<rank>-<n>x<dim>`, or the
    /// file's label.
    pub label: String,
}

impl Corpus {
    /// vecrecall's `lowrank:<n>:<dim>:<seed>:<rank>` corpus with `queries`
    /// held-out queries from another stream, every vector normalised.
    ///
    /// # Errors
    ///
    /// A size that is zero, a `rank` above `dim`, or one too large to hold.
    pub fn stand_in(n: usize, dim: usize, rank: usize, seed: u64, queries: usize) -> Result<Corpus, String> {
        if n == 0 || dim == 0 || rank == 0 || queries == 0 {
            return Err(format!(
                "a stand-in needs a positive n, dim, rank and query count, not {n}, {dim}, {rank} and {queries}"
            ));
        }
        if rank > dim {
            return Err(format!("rank {rank} exceeds dim {dim}"));
        }
        if n.max(queries).checked_mul(dim).and_then(|x| x.checked_mul(rank)).is_none() {
            return Err("n x dim x rank overflows".to_string());
        }
        Ok(Corpus {
            base: lowrank(n, dim, rank, seed, seed).normalised()?,
            queries: lowrank(queries, dim, rank, seed, query_seed(seed)).normalised()?,
            label: format!("lowrank{rank}-{n}x{dim}"),
        })
    }

    /// A corpus of articles: `n` vectors indexed and `queries` held out, each
    /// one paragraph of an article of `per` paragraphs, as a real corpus
    /// stores a document's passages. An article is a direction of a low-rank
    /// set, [`lowrank`]'s with intrinsic dimension `rank`, moved by one
    /// direction every article shares, as an embedding model's vectors share
    /// one, and normalised; a paragraph is its article's direction plus
    /// isotropic jitter. Paragraphs are dealt to rows at random, so both
    /// halves of the corpus, and the queries, hold paragraphs of the same
    /// articles, as two halves of a sample of Wikipedia's paragraphs do.
    ///
    /// The stand-in has neither the shared direction nor the articles: no
    /// axis of it has a mean or a skew to sign it by, and no vector of one
    /// half lies nearer one of the other than its neighbours do. This one has
    /// both, which is what the eigenvector observer reads in a real corpus.
    ///
    /// # Errors
    ///
    /// A size that is zero, a `rank` above `dim`, or one too large to hold.
    pub fn articles(
        n: usize,
        dim: usize,
        rank: usize,
        per: usize,
        seed: u64,
        queries: usize,
    ) -> Result<Corpus, String> {
        articles_dealt(n, dim, rank, per, seed, queries).map(|(corpus, _)| corpus)
    }

    /// A corpus read from JSONL, one `{"embedding": [...]}` per line (other
    /// fields are ignored), whose last `queries` lines are the queries and
    /// are not indexed. Every vector is normalised.
    ///
    /// # Errors
    ///
    /// A line that is not such an object, a component that is not a finite
    /// number, a vector whose length differs from the first's, a zero
    /// vector, or too few lines to hold the queries out and index anything.
    pub fn from_jsonl<R: BufRead>(reader: R, queries: usize, label: &str) -> Result<Corpus, String> {
        let mut dim = 0usize;
        let mut data: Vec<f64> = Vec::new();
        let mut rows = 0usize;
        for (at, line) in reader.lines().enumerate() {
            let ln = at + 1;
            let line = line.map_err(|e| format!("line {ln}: {e}"))?;
            let line = line.trim();
            if line.is_empty() {
                continue;
            }
            let Value::Map(m) = from_json(line).map_err(|e| format!("line {ln}: not JSON ({e})"))? else {
                return Err(format!("line {ln}: not a JSON object"));
            };
            let Some(Value::List(items)) = m.get("embedding") else {
                return Err(format!("line {ln}: no `embedding` list"));
            };
            if rows == 0 {
                dim = items.len();
                if dim == 0 {
                    return Err(format!("line {ln}: an empty embedding"));
                }
            } else if items.len() != dim {
                return Err(format!("line {ln}: {} components where the first line has {dim}", items.len()));
            }
            for item in items.iter() {
                let x = match item {
                    Value::Float(f) => *f,
                    Value::Int(i) => *i as f64,
                    other => return Err(format!("line {ln}: a component is not a number: {other:?}")),
                };
                if !x.is_finite() {
                    return Err(format!("line {ln}: a component is not a finite number"));
                }
                data.push(x);
            }
            rows += 1;
        }
        if queries == 0 || rows <= queries {
            return Err(format!("{rows} line(s) cannot hold out {queries} queries and still index anything"));
        }
        let asked = data.split_off((rows - queries) * dim);
        Ok(Corpus {
            base: Vectors { dim, data }.normalised()?,
            queries: Vectors { dim, data: asked }.normalised()?,
            label: label.to_string(),
        })
    }
}

/// [`Corpus::articles`], with the article each row's paragraph belongs to:
/// the indexed rows' first, then the queries'.
fn articles_dealt(
    n: usize,
    dim: usize,
    rank: usize,
    per: usize,
    seed: u64,
    queries: usize,
) -> Result<(Corpus, Vec<usize>), String> {
    if n == 0 || dim == 0 || rank == 0 || per == 0 || queries == 0 {
        return Err(format!(
            "articles need a positive n, dim, rank, paragraph and query count, not {n}, {dim}, {rank}, \
             {per} and {queries}"
        ));
    }
    if rank > dim {
        return Err(format!("rank {rank} exceeds dim {dim}"));
    }
    let total = n.checked_add(queries).ok_or("n + queries overflows")?;
    if total.checked_mul(dim).and_then(|x| x.checked_mul(rank)).is_none() {
        return Err("n x dim x rank overflows".to_string());
    }
    let count = total.div_ceil(per);
    let mut s = Stream(splitmix(seed ^ ARTICLE_SALT));
    let shared: Vec<f64> = (0..dim).map(|_| ARTICLE_SHARED * s.uniform()).collect();
    let mut centres = lowrank(count, dim, rank, seed, s.next_u64());
    for row in centres.data.chunks_mut(dim) {
        for (x, y) in row.iter_mut().zip(&shared) {
            *x += y;
        }
    }
    let centres = centres.normalised()?;
    // Article `a` has paragraphs `a·per..(a+1)·per`; Fisher and Yates
    // deal them to the rows.
    let mut owner: Vec<usize> = (0..total).map(|i| i / per).collect();
    for i in (1..total).rev() {
        let j = (s.next_u64() % (i as u64 + 1)) as usize;
        owner.swap(i, j);
    }
    let jitter = ARTICLE_JITTER / (dim as f64).sqrt();
    let mut data = Vec::with_capacity(total * dim);
    for &a in &owner {
        for &x in centres.row(a) {
            data.push(x + jitter * s.normal());
        }
    }
    let asked = data.split_off(n * dim);
    Ok((
        Corpus {
            base: Vectors { dim, data }.normalised()?,
            queries: Vectors { dim, data: asked }.normalised()?,
            label: format!("articles{per}-lowrank{rank}-{n}x{dim}"),
        },
        owner,
    ))
}

/// How a key moves a vector's components before its scale and its noise.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum KeyForm {
    /// Not at all: the key is its scale alone.
    Scale,
    /// A secret permutation of the components, drawn by Fisher and Yates.
    Permutation,
    /// A secret dense rotation: an orthogonal matrix drawn uniformly from
    /// all of them (Haar measure), so that every ciphertext component mixes
    /// every plaintext component. One drawn so has a reflection in it half
    /// the time, which changes no cosine and no distance either.
    Rotation,
}

impl KeyForm {
    /// The form's name, as `--keys` takes it and a document records it.
    #[must_use]
    pub fn name(self) -> &'static str {
        match self {
            KeyForm::Scale => "scale",
            KeyForm::Permutation => "permutation",
            KeyForm::Rotation => "rotation",
        }
    }

    /// The form a [`KeyForm::name`] names.
    #[must_use]
    pub fn parse(name: &str) -> Option<KeyForm> {
        [KeyForm::Scale, KeyForm::Permutation, KeyForm::Rotation]
            .into_iter()
            .find(|f| f.name() == name)
    }
}

/// How a key moves the components: `c = s · K · m + K · λ`, with `K` one
/// of these.
#[derive(Debug, Clone, PartialEq)]
enum Mix {
    /// `K` is the identity.
    None,
    /// `perm[j]` is the plaintext component ciphertext component `j`
    /// carries.
    Permutation(Vec<usize>),
    /// `K`, `dim x dim` by rows: ciphertext component `j` is row `j` dotted
    /// with the plaintext.
    Rotation(Vec<f64>),
}

/// A scale-and-perturb key: its secret scale, and how it moves the
/// components before the scale ([`KeyForm`]).
///
/// `β`, the scheme's noise, is fixed by a deployment; it is an argument here
/// so that one key can be swept across it. The coins of each encryption come
/// from the key and the encryption's nonce, which a key holder keeps beside
/// the ciphertext and decrypts with.
#[derive(Debug, Clone, PartialEq)]
pub struct Key {
    seed: u64,
    scale: f64,
    mix: Mix,
}

impl Key {
    /// The key of `seed` for vectors of `dim` components: a scale in
    /// [1, 16), then, by `form`, a permutation drawn by Fisher and Yates or
    /// a rotation: the orthogonal factor of `dim x dim` standard normals,
    /// signed to be uniform over all rotations; each from the same stream
    /// after the scale.
    #[must_use]
    pub fn derive(seed: u64, dim: usize, form: KeyForm) -> Key {
        let mut s = Stream(splitmix(seed ^ KEY_SALT));
        let scale = 1.0 + 15.0 * s.unit();
        let mix = match form {
            KeyForm::Scale => Mix::None,
            KeyForm::Permutation => {
                let mut p: Vec<usize> = (0..dim).collect();
                for i in (1..dim).rev() {
                    let j = (s.next_u64() % (i as u64 + 1)) as usize;
                    p.swap(i, j);
                }
                Mix::Permutation(p)
            }
            KeyForm::Rotation => Mix::Rotation(haar(&mut s, dim)),
        };
        Key { seed, scale, mix }
    }

    /// The secret scale.
    #[must_use]
    pub fn scale(&self) -> f64 {
        self.scale
    }

    /// How the key moves the components.
    #[must_use]
    pub fn form(&self) -> KeyForm {
        match self.mix {
            Mix::None => KeyForm::Scale,
            Mix::Permutation(_) => KeyForm::Permutation,
            Mix::Rotation(_) => KeyForm::Rotation,
        }
    }

    /// `s · K · m`: the plaintext's components moved, then scaled.
    fn mixed(&self, m: &[f64]) -> Vec<f64> {
        let dim = m.len();
        match &self.mix {
            Mix::None => m.iter().map(|x| self.scale * x).collect(),
            Mix::Permutation(p) => p.iter().map(|&src| self.scale * m[src]).collect(),
            Mix::Rotation(k) => (0..dim).map(|j| self.scale * dot(&k[j * dim..(j + 1) * dim], m)).collect(),
        }
    }

    /// `Kᵀ · x`: the inverse of the key's move, `K` being orthogonal.
    fn unmixed(&self, x: &[f64]) -> Vec<f64> {
        let dim = x.len();
        match &self.mix {
            Mix::None => x.to_vec(),
            Mix::Permutation(p) => {
                let mut m = vec![0.0; dim];
                for (j, &src) in p.iter().enumerate() {
                    m[src] = x[j];
                }
                m
            }
            Mix::Rotation(k) => {
                let mut m = vec![0.0; dim];
                for (j, xj) in x.iter().enumerate() {
                    for (mt, kjt) in m.iter_mut().zip(&k[j * dim..(j + 1) * dim]) {
                        *mt += kjt * xj;
                    }
                }
                m
            }
        }
    }

    /// `K`, `dim x dim` by rows.
    fn matrix(&self, dim: usize) -> Vec<f64> {
        match &self.mix {
            Mix::None => (0..dim * dim).map(|i| if i / dim == i % dim { 1.0 } else { 0.0 }).collect(),
            Mix::Permutation(p) => {
                let mut k = vec![0.0; dim * dim];
                for (j, &src) in p.iter().enumerate() {
                    k[j * dim + src] = 1.0;
                }
                k
            }
            Mix::Rotation(k) => k.clone(),
        }
    }

    /// The map the two keys define from `other`'s ciphertext components to
    /// this key's: `K Kₒᵀ`, `dim x dim` by rows, scale apart. It is what an
    /// observer of both keys' vectors is trying to find.
    fn map_from(&self, other: &Key, dim: usize) -> Vec<f64> {
        let (k, ko) = (self.matrix(dim), other.matrix(dim));
        let mut map = vec![0.0; dim * dim];
        for j in 0..dim {
            let row = &k[j * dim..(j + 1) * dim];
            for c in 0..dim {
                map[j * dim + c] = dot(row, &ko[c * dim..(c + 1) * dim]);
            }
        }
        map
    }

    /// `λ`: uniform in the ball of radius `s·β/4` in `dim` dimensions, from
    /// the coins of `nonce` — a direction from a standard normal and a radius
    /// `r · u^(1/dim)`. One nonce's `λ` at two `β`s points the same way, and
    /// its length is in proportion to `β`.
    fn perturbation(&self, dim: usize, beta: f64, nonce: u64) -> Vec<f64> {
        let mut s = Stream(splitmix(self.seed ^ NOISE_SALT) ^ splitmix(nonce));
        let g: Vec<f64> = (0..dim).map(|_| s.normal()).collect();
        let radius = self.scale * beta / 4.0 * s.unit().powf(1.0 / dim as f64);
        let n = norm(&g);
        if n > 0.0 {
            g.iter().map(|x| x * radius / n).collect()
        } else {
            vec![0.0; dim]
        }
    }

    /// `K · λ`: the noise of `nonce` at `beta`, drawn in the plaintext's
    /// frame and moved by the key as the vector is. The ball is isotropic and
    /// `K` orthogonal, so `K · λ` is as uniform in it as `λ`.
    fn moved_perturbation(&self, dim: usize, beta: f64, nonce: u64) -> Vec<f64> {
        // No noise moves to none, without a rotation's `dim²`.
        if beta == 0.0 {
            return vec![0.0; dim];
        }
        let lambda = self.perturbation(dim, beta, nonce);
        match &self.mix {
            Mix::None => lambda,
            Mix::Permutation(p) => p.iter().map(|&src| lambda[src]).collect(),
            Mix::Rotation(k) => (0..dim).map(|j| dot(&k[j * dim..(j + 1) * dim], &lambda)).collect(),
        }
    }

    /// `m` encrypted under this key at noise `beta`, with the coins of
    /// `nonce`: `c = s · K · m + K · λ`, the scheme's `s · m + λ` moved by
    /// the key.
    #[must_use]
    pub fn encrypt(&self, m: &[f64], beta: f64, nonce: u64) -> Vec<f64> {
        let lambda = self.moved_perturbation(m.len(), beta, nonce);
        self.mixed(m).iter().zip(&lambda).map(|(x, l)| x + l).collect()
    }

    /// What a key holder recovers from `c`, encrypted at `beta` with the
    /// coins of `nonce`: `(Kᵀ · c − λ) / s`, the plaintext, to rounding.
    #[must_use]
    pub fn decrypt(&self, c: &[f64], beta: f64, nonce: u64) -> Vec<f64> {
        let lambda = self.perturbation(c.len(), beta, nonce);
        self.unmixed(c)
            .iter()
            .zip(&lambda)
            .map(|(x, l)| (x - l) / self.scale)
            .collect()
    }

    /// Every row of `v` moved and scaled, `s · K · m`, before any noise: what
    /// a sweep perturbs at each `β`, so that a rotation's `dim²` per row is
    /// paid once and not once per `β`.
    fn mix_all(&self, v: &Vectors) -> Vectors {
        let mut data = Vec::with_capacity(v.data.len());
        for i in 0..v.len() {
            data.extend(self.mixed(v.row(i)));
        }
        Vectors { dim: v.dim, data }
    }

    /// Rows already moved and scaled by [`Key::mix_all`], each perturbed at
    /// `beta`, row `i` with the coins of `nonce0 + i` moved by the key: every
    /// row of what they were made from, encrypted.
    fn perturb_all(&self, mixed: &Vectors, beta: f64, nonce0: u64) -> Vectors {
        let mut data = Vec::with_capacity(mixed.data.len());
        for i in 0..mixed.len() {
            let lambda = self.moved_perturbation(mixed.dim, beta, nonce0 + i as u64);
            data.extend(mixed.row(i).iter().zip(&lambda).map(|(x, l)| x + l));
        }
        Vectors { dim: mixed.dim, data }
    }

    /// Every row of `v` encrypted, row `i` with the coins of `nonce0 + i`.
    #[cfg(test)]
    fn encrypt_all(&self, v: &Vectors, beta: f64, nonce0: u64) -> Vectors {
        self.perturb_all(&self.mix_all(v), beta, nonce0)
    }
}

/// A rotation of `dim` components drawn from `s`: the orthogonal factor of
/// a `dim x dim` matrix of standard normals, by Householder reflections,
/// each column signed so the triangular factor's diagonal is positive. That
/// sign makes the factorisation unique, and the factor then uniform over
/// every orthogonal matrix (Mezzadri, *How to generate random matrices from
/// the classical compact groups*, 2007). `dim x dim` by rows.
fn haar(s: &mut Stream, dim: usize) -> Vec<f64> {
    let n = dim;
    // Reduced in place to the triangular factor, a column at a time; each
    // column's reflector `I - 2vvᵀ/vᵀv`, acting on rows k.., is kept.
    let mut a: Vec<f64> = (0..n * n).map(|_| s.normal()).collect();
    let mut reflectors: Vec<Vec<f64>> = Vec::with_capacity(n);
    let mut signs = vec![1.0; n];
    let mut t = vec![0.0; n];
    for k in 0..n {
        let x: Vec<f64> = (k..n).map(|i| a[i * n + k]).collect();
        let len = norm(&x);
        // The diagonal entry the reflection leaves, of the sign that keeps
        // `v`'s first entry clear of cancellation.
        let alpha = if x[0] > 0.0 { -len } else { len };
        signs[k] = if alpha < 0.0 { -1.0 } else { 1.0 };
        let mut v = x;
        v[0] -= alpha;
        reflect(&mut a, n, k, &v, &mut t);
        reflectors.push(v);
    }
    // The orthogonal factor is the reflectors' product, each applied to the
    // identity last first; the k-th touches rows and columns k.. only.
    let mut q: Vec<f64> = (0..n * n).map(|i| if i / n == i % n { 1.0 } else { 0.0 }).collect();
    for (k, v) in reflectors.iter().enumerate().rev() {
        reflect(&mut q, n, k, v, &mut t);
    }
    for row in q.chunks_mut(n.max(1)) {
        for (x, sign) in row.iter_mut().zip(&signs) {
            *x *= sign;
        }
    }
    q
}

/// The reflector `I - 2vvᵀ/vᵀv`, `v` over rows `k..n`, applied from the left
/// to the columns `k..n` of the `n x n` matrix `m` by rows, a row at a time;
/// `t` is scratch of `n`. A zero `v` is the identity.
fn reflect(m: &mut [f64], n: usize, k: usize, v: &[f64], t: &mut [f64]) {
    let vv = dot(v, v);
    if vv == 0.0 {
        return;
    }
    let t = &mut t[k..n];
    t.iter_mut().for_each(|x| *x = 0.0);
    for (i, vi) in (k..n).zip(v) {
        for (tj, mij) in t.iter_mut().zip(&m[i * n + k..(i + 1) * n]) {
            *tj += vi * mij;
        }
    }
    let f = 2.0 / vv;
    for (i, vi) in (k..n).zip(v) {
        let w = vi * f;
        for (mij, tj) in m[i * n + k..(i + 1) * n].iter_mut().zip(t.iter()) {
            *mij -= w * tj;
        }
    }
}

/// What one sweep asks.
#[derive(Debug, Clone, PartialEq)]
pub struct Sweep {
    /// The neighbours each query asks for.
    pub k: usize,
    /// The noise levels, in the units of the unit sphere; 0 is scale (and
    /// permutation) alone.
    pub betas: Vec<f64>,
    /// The known-pair counts the recovery is measured at.
    pub known_pairs: Vec<usize>,
    /// The seed of the key the corpus and its queries are encrypted under.
    /// The misrouted queries' key is derived from it.
    pub key_seed: u64,
    /// The forms of key measured, each at every `β`, in this order. Both
    /// keys of a form are drawn from the same seeds as every other form's,
    /// so their scales are the same, and so is their noise in the
    /// plaintext's frame, which each key moves with the vector: one seed's
    /// ciphertexts under two forms are orthogonal images of each other, and
    /// differ by the key alone.
    pub forms: Vec<KeyForm>,
}

/// Mean recall@k of each arm over one set of vectors.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Recalls {
    /// The HNSW, cosine.
    pub cosine_ann: f64,
    /// The exhaustive cosine scan.
    pub cosine_exact: f64,
    /// The exhaustive euclidean scan.
    pub euclidean_exact: f64,
    /// The HNSW against the exhaustive cosine scan of the same vectors.
    pub index: f64,
}

/// What an observer of both keys' stored vectors recovered, holding no
/// plaintext.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Observed {
    /// The misrouted queries' recall, by the exhaustive cosine scan, after
    /// the observer's map takes them into the corpus key's frame.
    pub recall: f64,
    /// The share of the ciphertext's components the observer's map rebuilds:
    /// those whose row of its map lies within cosine 0.9 of the same row of
    /// the map the two keys define.
    pub components: f64,
    /// How closely the observer's map carries the other tenant's stored
    /// vectors into the corpus key's frame: the mean cosine between each
    /// one taken by its map and the same one taken by the map the two keys
    /// define. A map right along the directions the vectors vary in carries
    /// them closely though few of its rows, which also span the directions
    /// they hardly vary in, are rebuilt.
    pub carried: f64,
}

/// What an observer who reads one key's stored vectors, and holds
/// embeddings of its own from the same model in the clear, recovers of that
/// key's plaintexts with the eigenvector observer's map from the stored
/// vectors to its own: the mean cosine between each stored vector, taken by
/// the map, and its plaintext. Its own embeddings are the corpus's second
/// half; the stored vectors, the first half under the corpus's key.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Decrypted {
    /// After the eigenvector observer's pairing alone.
    pub paired: f64,
    /// After its refinement.
    pub refined: f64,
    /// How many starts that refinement searched, as [`BetaRow::starts`]
    /// counts them.
    pub starts: usize,
}

/// One `β`'s measurements under one form of key.
#[derive(Debug, Clone, PartialEq)]
pub struct BetaRow {
    /// The noise.
    pub beta: f64,
    /// Every query under the corpus's own key.
    pub recalls: Recalls,
    /// Every query under another key, by the exhaustive cosine scan.
    pub other_key: f64,
    /// The same queries after the component observer's match of the two
    /// keys' components.
    pub by_components: Observed,
    /// The same queries after the eigenvector observer's pairing of the two
    /// keys' covariance eigenvectors.
    pub by_eigenvectors: Observed,
    /// The same queries after the eigenvector observer's pairing, refined by
    /// pairing each set's vectors with their nearest in the other.
    pub by_neighbours: Observed,
    /// How many starts the refinement behind `by_neighbours` searched: one
    /// for each choice of the signs the pairing could not read on its
    /// largest axes, 16 at most. A search of one start is never cut, so its
    /// map is the one that start, run to the end, gives. In a search of
    /// more, the halving may drop the start that would have ended with the
    /// most pairs, and the figure is then below what every start run to the
    /// end finds.
    pub starts: usize,
    /// What the eigenvector observer recovers of one key's plaintexts when
    /// its second set is embeddings of its own, in the clear.
    pub by_reference: Decrypted,
    /// `(known pairs, mean cosine of a recovered vector to its plaintext)`.
    pub recovered: Vec<(usize, f64)>,
}

/// One form of key's rows.
#[derive(Debug, Clone, PartialEq)]
pub struct KeyRows {
    /// The form both keys took.
    pub form: KeyForm,
    /// One row per `β`, in the order asked.
    pub rows: Vec<BetaRow>,
}

/// The eigenvector observer's control at one `β`: whether its refined map
/// recovered the permutation, as the component observer does, so that what
/// it finds against the rotation at that `β` bounds what a rotation keeps;
/// and what it found against the rotation, which, where it reaches the same
/// bar, is a leak whether the control passed or not.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Control {
    /// The noise.
    pub beta: f64,
    /// What the misrouted queries found under the permutation after the
    /// eigenvector observer's refined map.
    pub found: f64,
    /// What the corpus's own permuted key found, by the same scan.
    pub own: f64,
    /// What an answer to another question finds beside the permuted key's
    /// queries: chance (`k / n`), an unrelated query, or the misrouted
    /// queries before any observer, whichever finds most. An observer whose
    /// map recovered nothing finds about this much.
    pub floor: f64,
    /// Whether `own` is at least [`CONTROL_CLEAR`] times `floor`: whether the
    /// permuted key's own queries found enough of their neighbours for the
    /// observer to have any to recover. Where they did not, the control
    /// cannot pass, and the `β` shows nothing either way.
    pub recoverable: bool,
    /// Whether the control passed: `recoverable`, and `found` above `floor`
    /// by at least [`CONTROL_SHARE`] of what `own` is above it.
    pub passed: bool,
    /// What the misrouted queries found under the rotation after the same
    /// observer's refined map.
    pub rotated: f64,
    /// What the corpus's own rotated key found, by the same scan.
    pub rotated_own: f64,
    /// Whether the observer recovered the rotation, by the rule `passed`
    /// holds the permutation to, against the rotation's own floor (its
    /// misroute in place of the permutation's). A recovery shows at least
    /// that much leaks, whatever the control says.
    pub rotation_recovered: bool,
}

impl Control {
    /// What the control at this `β` says, as its line ends: whether the
    /// rotation's figure counts, leaks, shows nothing about a stronger
    /// observer, or whether there was nothing to recover.
    #[must_use]
    pub fn verdict(&self) -> &'static str {
        match (self.passed, self.rotation_recovered, self.recoverable) {
            (true, _, _) => "it recovered the permutation, so its figure against the rotation counts",
            (false, true, _) => {
                "it did not recover the permutation, but it recovered the rotation, so that much leaks \
                 to it all the same"
            }
            (false, false, true) => {
                "it did not recover the permutation, so its figure against the rotation shows nothing \
                 about a stronger observer"
            }
            (false, false, false) => {
                "the permuted key's own queries found too few of their neighbours, beside what an answer \
                 to another question finds, for the observer to have any to recover, so this beta shows \
                 nothing either way"
            }
        }
    }

    /// The control's line, as encrecall prints it.
    #[must_use]
    pub fn line(&self) -> String {
        format!(
            "control at beta {}: under the permutation the eigenvector observer's refined map found \
             {:.4} where the key's own queries found {:.4} (an answer to another question finds {:.4}), \
             and under the rotation it found {:.4} where the key's own queries found {:.4}: {}",
            self.beta,
            self.found,
            self.own,
            self.floor,
            self.rotated,
            self.rotated_own,
            self.verdict()
        )
    }
}

/// Whether a key's own queries, finding `own` of their neighbours where an
/// answer to another question finds `floor`, found enough for an observer
/// to have any to recover ([`CONTROL_CLEAR`]).
fn clear_of(own: f64, floor: f64) -> bool {
    own > 0.0 && own >= CONTROL_CLEAR * floor
}

/// Whether an observer whose map found `found` of the misrouted queries'
/// neighbours recovered the key whose own queries found `own`: there were
/// neighbours to recover, and it found at least [`CONTROL_SHARE`] of what
/// the key finds above `floor`.
fn recovers(found: f64, own: f64, floor: f64) -> bool {
    clear_of(own, floor) && found - floor >= CONTROL_SHARE * (own - floor)
}

/// A sweep's result.
#[derive(Debug, Clone, PartialEq)]
pub struct Report {
    /// The corpus's label.
    pub corpus: String,
    /// Vectors indexed.
    pub n: usize,
    /// Their components.
    pub dim: usize,
    /// Queries asked.
    pub queries: usize,
    /// Neighbours asked for.
    pub k: usize,
    /// The recall of an answer drawn at random: `k / n`.
    pub chance: f64,
    /// The recall of the true neighbours of an UNRELATED query, a random
    /// direction, against each query's own: what an answer to another
    /// question finds.
    pub unrelated: f64,
    /// The baseline, over the plaintext.
    pub plaintext: Recalls,
    /// One entry per form of key, in the order asked.
    pub keys: Vec<KeyRows>,
    /// What the instrument found wrong with its own run: a query answered by
    /// an arm other than the one asked for, an index that did not hold every
    /// vector. A run with any is no measurement.
    pub failures: Vec<String>,
}

impl Report {
    /// The rows of `form`, if it was measured.
    #[must_use]
    pub fn rows(&self, form: KeyForm) -> Option<&[BetaRow]> {
        self.keys.iter().find(|k| k.form == form).map(|k| k.rows.as_slice())
    }

    /// The eigenvector observer's control at every `β` measured under both
    /// a permutation and a rotation, in the permutation's order: whether the
    /// observer's refined map recovered the permutation there. Where it did
    /// not, it is a weaker attack than the one the permutation falls to, and
    /// a figure it finds against the rotation below the bar shows nothing
    /// about a stronger one; a figure at the bar is a recovery all the same
    /// ([`Control::rotation_recovered`]). Where the key's own queries found
    /// about what an answer to another question finds, there was nothing to
    /// recover, and the control does not pass ([`Control::recoverable`]).
    /// Empty when either form is missing.
    #[must_use]
    pub fn control(&self) -> Vec<Control> {
        let (Some(permuted), Some(rotated)) = (self.rows(KeyForm::Permutation), self.rows(KeyForm::Rotation)) else {
            return Vec::new();
        };
        let floor = |row: &BetaRow| self.chance.max(self.unrelated).max(row.other_key);
        let recovered = |row: &BetaRow| recovers(row.by_neighbours.recall, row.recalls.cosine_exact, floor(row));
        permuted
            .iter()
            .filter_map(|p| rotated.iter().find(|r| r.beta == p.beta).map(|r| (p, r)))
            .map(|(p, r)| Control {
                beta: p.beta,
                found: p.by_neighbours.recall,
                own: p.recalls.cosine_exact,
                floor: floor(p),
                recoverable: clear_of(p.recalls.cosine_exact, floor(p)),
                passed: recovered(p),
                rotated: r.by_neighbours.recall,
                rotated_own: r.recalls.cosine_exact,
                rotation_recovered: recovered(r),
            })
            .collect()
    }

    /// The `β`s at which the eigenvector observer passed its control, where
    /// its figure against the rotation counts.
    #[must_use]
    pub fn bounded_betas(&self) -> Vec<f64> {
        self.control().iter().filter(|c| c.passed).map(|c| c.beta).collect()
    }

    /// The control's lines, as encrecall prints them: one per `β`
    /// ([`Control::line`]), then, where the observer passed at no `β`, a
    /// line saying what that leaves shown. None when there is no control.
    #[must_use]
    pub fn control_lines(&self) -> Vec<String> {
        let control = self.control();
        let mut lines: Vec<String> = control.iter().map(Control::line).collect();
        if control.is_empty() || control.iter().any(|c| c.passed) {
            return lines;
        }
        lines.push(if control.iter().any(|c| c.recoverable) {
            format!(
                "the eigenvector observer's refined map recovered the permutation at no beta (the bar \
                 is {CONTROL_SHARE} of what the own key's queries find above an answer to another \
                 question): it is weaker than the observer the permutation falls to, and nothing here \
                 shows the rotation holds against a stronger one"
            )
        } else {
            format!(
                "at no beta did the permuted key's own queries find {CONTROL_CLEAR} times what an answer \
                 to another question finds: the observer had no neighbours to recover, and nothing here \
                 shows what either key keeps from it"
            )
        });
        lines
    }

    /// How far the exhaustive cosine scan's recall falls below the
    /// exhaustive euclidean scan's at its worst, over the plaintext and every
    /// `β` of every form; negative when cosine is ahead everywhere.
    #[must_use]
    pub fn cosine_gap(&self) -> f64 {
        std::iter::once(&self.plaintext)
            .chain(self.keys.iter().flat_map(|k| k.rows.iter().map(|r| &r.recalls)))
            .map(|r| r.euclidean_exact - r.cosine_exact)
            .fold(f64::NEG_INFINITY, f64::max)
    }

    /// Whether cosine loses neighbours the scheme's own distance keeps, by
    /// more than [`COSINE_GAP_TOLERANCE`]: the condition under which the
    /// approximate arm would need a euclidean metric.
    #[must_use]
    pub fn cosine_degrades(&self) -> bool {
        self.cosine_gap() > COSINE_GAP_TOLERANCE
    }

    /// The report as a JSON-ready value.
    #[must_use]
    pub fn to_value(&self) -> Value {
        fn map(pairs: Vec<(&str, Value)>) -> Value {
            Value::Map(pairs.into_iter().map(|(k, v)| (k.to_string(), v)).collect())
        }
        fn int(n: usize) -> Value {
            Value::Int(i64::try_from(n).unwrap_or(i64::MAX))
        }
        fn recalls(r: &Recalls) -> Value {
            map(vec![
                ("cosine_ann", Value::Float(r.cosine_ann)),
                ("cosine_exact", Value::Float(r.cosine_exact)),
                ("euclidean_exact", Value::Float(r.euclidean_exact)),
                ("index", Value::Float(r.index)),
            ])
        }
        fn observed(o: &Observed) -> Value {
            map(vec![
                ("recall", Value::Float(o.recall)),
                ("components", Value::Float(o.components)),
                ("carried", Value::Float(o.carried)),
            ])
        }
        let row = |r: &BetaRow| {
            map(vec![
                ("beta", Value::Float(r.beta)),
                ("recalls", recalls(&r.recalls)),
                ("other_key", Value::Float(r.other_key)),
                ("by_components", observed(&r.by_components)),
                ("by_eigenvectors", observed(&r.by_eigenvectors)),
                ("by_neighbours", observed(&r.by_neighbours)),
                ("starts", int(r.starts)),
                (
                    "by_reference",
                    map(vec![
                        ("paired", Value::Float(r.by_reference.paired)),
                        ("refined", Value::Float(r.by_reference.refined)),
                        ("starts", int(r.by_reference.starts)),
                    ]),
                ),
                (
                    "recovered",
                    Value::List(
                        r.recovered
                            .iter()
                            .map(|(p, c)| map(vec![("pairs", int(*p)), ("cosine", Value::Float(*c))]))
                            .collect::<Vec<_>>()
                            .into(),
                    ),
                ),
            ])
        };
        let keys = self
            .keys
            .iter()
            .map(|k| {
                map(vec![
                    ("form", Value::Str(k.form.name().to_string())),
                    ("betas", Value::List(k.rows.iter().map(row).collect::<Vec<_>>().into())),
                ])
            })
            .collect::<Vec<_>>();
        let control = self
            .control()
            .iter()
            .map(|c| {
                map(vec![
                    ("beta", Value::Float(c.beta)),
                    ("found", Value::Float(c.found)),
                    ("own", Value::Float(c.own)),
                    ("floor", Value::Float(c.floor)),
                    ("recoverable", Value::Bool(c.recoverable)),
                    ("passed", Value::Bool(c.passed)),
                    ("rotated", Value::Float(c.rotated)),
                    ("rotated_own", Value::Float(c.rotated_own)),
                    ("rotation_recovered", Value::Bool(c.rotation_recovered)),
                ])
            })
            .collect::<Vec<_>>();
        map(vec![
            ("workload", Value::Str("encrecall".to_string())),
            ("corpus", Value::Str(self.corpus.clone())),
            ("n", int(self.n)),
            ("dim", int(self.dim)),
            ("queries", int(self.queries)),
            ("k", int(self.k)),
            ("chance", Value::Float(self.chance)),
            ("unrelated", Value::Float(self.unrelated)),
            ("plaintext", recalls(&self.plaintext)),
            ("keys", Value::List(keys.into())),
            ("control", Value::List(control.into())),
            ("cosine_gap", Value::Float(self.cosine_gap())),
            ("cosine_degrades", Value::Bool(self.cosine_degrades())),
            (
                "failures",
                Value::List(self.failures.iter().cloned().map(Value::Str).collect::<Vec<_>>().into()),
            ),
        ])
    }
}

/// Whether `sweep` can be measured over `corpus` as asked.
///
/// # Errors
///
/// A `k` of 0 or above the corpus's size, queries of another dimension, a
/// negative or non-finite `β`, a pair count of 0 or not below the corpus's
/// size, or no form of key, or one named twice; each named.
pub fn check(corpus: &Corpus, sweep: &Sweep) -> Result<(), String> {
    let (base, queries) = (&corpus.base, &corpus.queries);
    let (n, dim, k) = (base.len(), base.dim, sweep.k);
    if k == 0 || k > n {
        return Err(format!("--k {k} must be from 1 to the corpus's {n} vectors"));
    }
    if queries.is_empty() || queries.dim != dim {
        return Err(format!(
            "{} queries of {} components cannot ask a corpus of {dim}",
            queries.len(),
            queries.dim
        ));
    }
    if let Some(b) = sweep.betas.iter().find(|b| !(b.is_finite() && **b >= 0.0)) {
        return Err(format!("--betas: {b} is not a finite number of at least 0"));
    }
    if let Some(p) = sweep.known_pairs.iter().find(|p| **p == 0 || **p >= n) {
        return Err(format!("--known-pairs: {p} must be from 1 to {}", n - 1));
    }
    if sweep.forms.is_empty() {
        return Err("--keys names no form of key".to_string());
    }
    let mut seen = BTreeSet::new();
    if let Some(f) = sweep.forms.iter().find(|f| !seen.insert(**f)) {
        return Err(format!("--keys names `{}` twice", f.name()));
    }
    Ok(())
}

/// Run a sweep over `corpus`.
///
/// # Errors
///
/// A sweep [`check`] refuses, or an engine error.
pub fn run(corpus: &Corpus, sweep: &Sweep) -> Result<Report, String> {
    check(corpus, sweep)?;
    let (base, queries) = (&corpus.base, &corpus.queries);
    let (n, dim, k) = (base.len(), base.dim, sweep.k);
    let truth = ground_truth(base, queries, k);
    // What a query that asks something else finds: one random direction per
    // query, scored as the truth is, for a misrouted query's recall to be
    // read beside.
    let mut s = Stream(splitmix(sweep.key_seed ^ UNRELATED_SALT));
    let random = Vectors {
        dim,
        data: (0..queries.len() * dim).map(|_| s.normal()).collect(),
    }
    .normalised()?;
    let unrelated = mean_recall(&ground_truth(base, &random, k), &truth, k);
    let mut failures = Vec::new();
    let (plaintext, _) = measure(base, queries, &truth, k, "the plaintext", &mut failures)?;
    // The observer's two sets: the corpus key's first half, and the second
    // half as the other tenant's, under the other key, so that they share no
    // vector.
    let half = n / 2;
    let their_base = base.rows(half, n);
    // The same second half, in the clear, is the reference observer's own
    // embeddings; it is scored against the first half's plaintexts.
    let reference_moments = moments(&their_base);
    let own_plain = base.rows(0, half);
    let mut keys = Vec::with_capacity(sweep.forms.len());
    for &form in &sweep.forms {
        let key = Key::derive(sweep.key_seed, dim, form);
        let other = Key::derive(splitmix(sweep.key_seed ^ OTHER_SALT), dim, form);
        let truth_map = key.map_from(&other, dim);
        // Moved and scaled once; each `β` only adds its noise.
        let (ours_mixed, asked_mixed) = (key.mix_all(base), key.mix_all(queries));
        let (misrouted_mixed, theirs_mixed) = (other.mix_all(queries), other.mix_all(&their_base));
        let mut rows = Vec::with_capacity(sweep.betas.len());
        for &beta in &sweep.betas {
            let what = format!("{} key, beta {beta}", form.name());
            let sealed = key.perturb_all(&ours_mixed, beta, 0);
            let asked = key.perturb_all(&asked_mixed, beta, QUERY_NONCE);
            let misrouted = other.perturb_all(&misrouted_mixed, beta, QUERY_NONCE);
            let theirs = other.perturb_all(&theirs_mixed, beta, half as u64);
            let ours = sealed.rows(0, half);
            let (a, b) = (moments(&ours), moments(&theirs));
            let (recalls, g) = measure(&sealed, &asked, &truth, k, &what, &mut failures)?;
            let other_key = mean_recall(&exact(&g, COSINE, &misrouted, k, &what, &mut failures)?, &truth, k);
            // Where the keys' map takes the other tenant's stored vectors.
            let placed = apply(&truth_map, &theirs);
            let matched = permutation_map(&align(&a.cov, &b.cov, dim));
            let pairing = Pairing::read(&ours, &theirs, &a, &b);
            let paired = pairing.map();
            let (refined, starts) = pairing.refined(&ours, &theirs);
            let mut observe = |map: &[f64]| -> Result<Observed, String> {
                Ok(Observed {
                    recall: mean_recall(
                        &exact(&g, COSINE, &apply(map, &misrouted), k, &what, &mut failures)?,
                        &truth,
                        k,
                    ),
                    components: rebuilt(map, &truth_map, dim),
                    carried: mean_cosine(&apply(map, &theirs), &placed),
                })
            };
            let by_components = observe(&matched)?;
            let by_eigenvectors = observe(&paired)?;
            let by_neighbours = observe(&refined)?;
            // The reference observer maps the corpus key's stored vectors
            // into the frame of its own plaintext embeddings.
            let read = Pairing::read(&their_base, &ours, &reference_moments, &a);
            let (reference_map, reference_starts) = read.refined(&their_base, &ours);
            let by_reference = Decrypted {
                paired: mean_cosine(&apply(&read.map(), &ours), &own_plain),
                refined: mean_cosine(&apply(&reference_map, &ours), &own_plain),
                starts: reference_starts,
            };
            let recovered = sweep
                .known_pairs
                .iter()
                .map(|&p| recover(base, &sealed, p).map(|c| (p, c)))
                .collect::<Result<Vec<_>, String>>()?;
            rows.push(BetaRow {
                beta,
                recalls,
                other_key,
                by_components,
                by_eigenvectors,
                by_neighbours,
                starts,
                by_reference,
                recovered,
            });
        }
        keys.push(KeyRows { form, rows });
    }
    Ok(Report {
        corpus: corpus.label.clone(),
        n,
        dim,
        queries: queries.len(),
        k,
        chance: k as f64 / n as f64,
        unrelated,
        plaintext,
        keys,
        failures,
    })
}

/// The exact top `k` of every query, as rows, best first: the cosine over
/// unit vectors, which is their dot product, in `f64`; ties to the smaller
/// row. No engine call is made here, and none may be: a truth taken from the
/// engine's own exact arm would score that arm 1.0 by construction.
fn ground_truth(base: &Vectors, queries: &Vectors, k: usize) -> Vec<Vec<usize>> {
    let n = base.len();
    let better = |a: &(f64, usize), b: &(f64, usize)| b.0.total_cmp(&a.0).then(a.1.cmp(&b.1));
    let mut scored: Vec<(f64, usize)> = Vec::with_capacity(n);
    (0..queries.len())
        .map(|qi| {
            let q = queries.row(qi);
            scored.clear();
            scored.extend((0..n).map(|i| (dot(base.row(i), q), i)));
            if k < n {
                scored.select_nth_unstable_by(k - 1, better);
                scored.truncate(k);
            }
            scored.sort_by(better);
            scored.iter().map(|s| s.1).collect()
        })
        .collect()
}

/// recall@k of one answer: `|got ∩ truth| / k`. A repeated answer counts
/// once.
fn recall_at(got: &[usize], truth: &[usize], k: usize) -> f64 {
    let want: BTreeSet<usize> = truth.iter().take(k).copied().collect();
    let found: BTreeSet<usize> = got.iter().take(k).copied().collect();
    found.intersection(&want).count() as f64 / k as f64
}

/// The mean recall@k of every query's answer.
fn mean_recall(answers: &[Vec<usize>], truth: &[Vec<usize>], k: usize) -> f64 {
    let sum: f64 = answers.iter().zip(truth).map(|(a, t)| recall_at(a, t, k)).sum();
    sum / answers.len().max(1) as f64
}

/// A graph over an in-memory store holding `rows` as `:V:W {i, e}` nodes,
/// under both indexes.
fn load(rows: &Vectors) -> Result<Graph, String> {
    let g = Graph::new(Store::new(), Realm(1), Namespace(1));
    for ddl in INDEX_DDL {
        let stmt = parse_any(ddl).map_err(|e| format!("{ddl}: {e}"))?;
        run_stmt(&g, &stmt, BTreeMap::new()).map_err(|e| format!("{ddl}: {e}"))?;
    }
    let labels = vec!["V".to_string(), "W".to_string()];
    for i in 0..rows.len() {
        let mut props = BTreeMap::new();
        props.insert(
            "i".to_string(),
            Value::Int(i64::try_from(i).map_err(|_| format!("row {i} has no i64 id"))?),
        );
        let e: Vec<Value> = rows.row(i).iter().map(|x| Value::Float(*x)).collect();
        props.insert("e".to_string(), Value::List(e.into()));
        g.create_node(&labels, &props).map_err(|e| format!("node {i}: {e}"))?;
    }
    Ok(g)
}

/// The `i` of every hit, in rank order.
fn ids_of(hits: &[(Value, f64)]) -> Result<Vec<usize>, String> {
    hits.iter()
        .map(|(n, _)| match n {
            Value::Node { props, .. } => match props.get("i") {
                Some(Value::Int(i)) => usize::try_from(*i).map_err(|_| format!("a hit carries i = {i}")),
                other => Err(format!("a hit carries no integer `i`: {other:?}")),
            },
            other => Err(format!("a hit is not a node: {other:?}")),
        })
        .collect()
}

/// Every query asked of `index` by its exhaustive scan, the crossover set
/// above any population. A query the plan reports as answered otherwise is
/// recorded in `failures`.
fn exact(
    g: &Graph,
    index: &str,
    queries: &Vectors,
    k: usize,
    what: &str,
    failures: &mut Vec<String>,
) -> Result<Vec<Vec<usize>>, String> {
    g.set_vector_exact_max(usize::MAX);
    let mut out = Vec::with_capacity(queries.len());
    for qi in 0..queries.len() {
        let (hits, plan) = g
            .vector_query(index, k, queries.row(qi))
            .map_err(|e| format!("{what}, {index}, query {qi}: {e}"))?;
        if plan.arm != VectorArm::Exact {
            failures.push(format!(
                "{what}: query {qi} of the exhaustive arm of `{index}` was answered by {:?}",
                plan.arm
            ));
        }
        out.push(ids_of(&hits)?);
    }
    Ok(out)
}

/// The four recalls of `queries` over `rows`, and the graph that answered
/// them.
fn measure(
    rows: &Vectors,
    queries: &Vectors,
    truth: &[Vec<usize>],
    k: usize,
    what: &str,
    failures: &mut Vec<String>,
) -> Result<(Recalls, Graph), String> {
    let g = load(rows)?;
    // The crossover below the population, so the HNSW answers; the first
    // query builds it.
    g.set_vector_exact_max(0);
    let mut ann = Vec::with_capacity(queries.len());
    for qi in 0..queries.len() {
        let (hits, plan) = g
            .vector_query(COSINE, k, queries.row(qi))
            .map_err(|e| format!("{what}, query {qi}: {e}"))?;
        if !matches!(plan.arm, VectorArm::Ann { .. }) {
            failures.push(format!(
                "{what}: query {qi} of the approximate arm was answered by {:?}",
                plan.arm
            ));
        }
        if plan.eligible != rows.len() {
            failures.push(format!(
                "{what}: the index answered from {} of the {} vectors loaded ({} skipped)",
                plan.eligible,
                rows.len(),
                plan.skipped
            ));
        }
        ann.push(ids_of(&hits)?);
    }
    let by_cosine = exact(&g, COSINE, queries, k, what, failures)?;
    let by_distance = exact(&g, EUCLIDEAN, queries, k, what, failures)?;
    let index = ann.iter().zip(&by_cosine).map(|(a, e)| recall_at(a, e, k)).sum::<f64>() / ann.len().max(1) as f64;
    Ok((
        Recalls {
            cosine_ann: mean_recall(&ann, truth, k),
            cosine_exact: mean_recall(&by_cosine, truth, k),
            euclidean_exact: mean_recall(&by_distance, truth, k),
            index,
        },
        g,
    ))
}

/// The component observer's match of two keys' components, from the
/// [`moments`] of their ciphertexts alone: `matched[j]` is the component of
/// theirs taken to carry what component `j` of ours carries. Each pair of
/// components first costs the squared difference of their [`signatures`],
/// and the match is the assignment of least total cost. Then, with a match
/// in hand, a pair costs the squared difference of their covariances with
/// every other component, read in the matched order and with their signs,
/// which the sorted magnitudes could not compare; that is repeated until the
/// match stops changing, at most [`REFINEMENTS`] times.
fn align(ca: &[f64], cb: &[f64], dim: usize) -> Vec<usize> {
    let (a, b) = (signatures(ca, dim), signatures(cb, dim));
    let mut cost = vec![0.0; dim * dim];
    for (i, sa) in a.iter().enumerate() {
        for (j, sb) in b.iter().enumerate() {
            cost[i * dim + j] = sa.iter().zip(sb).map(|(x, y)| (x - y) * (x - y)).sum();
        }
    }
    let mut matched = assignment(&cost, dim);
    for _ in 0..REFINEMENTS {
        for i in 0..dim {
            for j in 0..dim {
                cost[i * dim + j] = (0..dim)
                    .map(|c| {
                        let d = ca[i * dim + c] - cb[j * dim + if c == i { j } else { matched[c] }];
                        d * d
                    })
                    .sum();
            }
        }
        let next = assignment(&cost, dim);
        if next == matched {
            break;
        }
        matched = next;
    }
    matched
}

/// A set's mean, and the covariance of its components, `dim x dim` by rows,
/// divided by its total variance: a reordering of the components reorders
/// the covariance, a rotation rotates it, and the division takes a key's
/// scale out. A set with no variance has a covariance of zeros.
struct Moments {
    mean: Vec<f64>,
    cov: Vec<f64>,
}

/// The [`Moments`] of the rows of `v`.
fn moments(v: &Vectors) -> Moments {
    let (rows, dim) = (v.len(), v.dim);
    let mut mean = vec![0.0; dim];
    for i in 0..rows {
        for (m, x) in mean.iter_mut().zip(v.row(i)) {
            *m += x;
        }
    }
    mean.iter_mut().for_each(|m| *m /= rows.max(1) as f64);
    // The lower triangle, unscaled: the division by the total takes the
    // count out with the key's scale.
    let mut cov = vec![0.0; dim * dim];
    let mut centred = vec![0.0; dim];
    for i in 0..rows {
        for ((c, x), m) in centred.iter_mut().zip(v.row(i)).zip(&mean) {
            *c = x - m;
        }
        for a in 0..dim {
            let ca = centred[a];
            for (s, cb) in cov[a * dim..=a * dim + a].iter_mut().zip(&centred) {
                *s += ca * cb;
            }
        }
    }
    let total: f64 = (0..dim).map(|a| cov[a * dim + a]).sum();
    let per = if total > 0.0 && total.is_finite() { 1.0 / total } else { 0.0 };
    for a in 0..dim {
        for b in 0..=a {
            let x = cov[a * dim + b] * per;
            cov[a * dim + b] = x;
            cov[b * dim + a] = x;
        }
    }
    Moments { mean, cov }
}

/// The map a component observer's match defines, `dim x dim` by rows:
/// component `j` of ours is component `matched[j]` of theirs.
fn permutation_map(matched: &[usize]) -> Vec<f64> {
    let dim = matched.len();
    let mut map = vec![0.0; dim * dim];
    for (j, &m) in matched.iter().enumerate() {
        map[j * dim + m] = 1.0;
    }
    map
}

/// The share of the rows of an observer's `map` within cosine [`REBUILT`]
/// of the same rows of `truth`, the map the two keys define.
fn rebuilt(map: &[f64], truth: &[f64], dim: usize) -> f64 {
    let close = (0..dim)
        .filter(|&j| cosine(&map[j * dim..(j + 1) * dim], &truth[j * dim..(j + 1) * dim]) >= REBUILT)
        .count();
    close as f64 / dim.max(1) as f64
}

/// Every row of `v` taken through `map`, `dim x dim` by rows.
fn apply(map: &[f64], v: &Vectors) -> Vectors {
    let dim = v.dim;
    let mut data = Vec::with_capacity(v.data.len());
    for i in 0..v.len() {
        let row = v.row(i);
        data.extend((0..dim).map(|j| dot(&map[j * dim..(j + 1) * dim], row)));
    }
    Vectors { dim, data }
}

/// The eigenvector observer's map from theirs to ours, `dim x dim` by rows,
/// from the ciphertexts and their [`moments`] alone: their [`Pairing`]'s
/// map.
#[cfg(test)]
fn eigen_align(ours: &Vectors, theirs: &Vectors, a: &Moments, b: &Moments) -> Vec<f64> {
    Pairing::read(ours, theirs, a, b).map()
}

/// What the eigenvector observer reads from two sets of vectors, each
/// stored under a key or in the clear, and their [`moments`]. Each set's
/// covariance eigenvectors are paired in the
/// order of their eigenvalues, largest first; an eigenvector's sign is
/// arbitrary, so each pair's is read from the two sets' standardised means
/// along their axes, or from their skewnesses along them, whichever the two
/// show more clearly against its sampling error, and the pair is flipped
/// where the two disagree.
struct Pairing {
    dim: usize,
    /// Our set's unit eigenvectors as rows, largest eigenvalue first.
    ours: Vec<f64>,
    /// Theirs, in the same order.
    theirs: Vec<f64>,
    /// Each pair's sign, `dᵢ`: -1 where the two sets' axes point opposite
    /// ways.
    signs: Vec<f64>,
    /// How clearly each pair's sign was read: how many standard errors the
    /// statistic it was read from stands from zero, in the set that shows it
    /// less.
    clear: Vec<f64>,
}

impl Pairing {
    fn read(ours: &Vectors, theirs: &Vectors, a: &Moments, b: &Moments) -> Pairing {
        let dim = ours.dim;
        let (_, ua) = symmetric_eigen(&a.cov, dim);
        let (_, ub) = symmetric_eigen(&b.cov, dim);
        let (sa, sb) = (axis_shape(ours, &a.mean, &ua), axis_shape(theirs, &b.mean, &ub));
        let n = ours.len().min(theirs.len()).max(1) as f64;
        let (signs, clear) = sa
            .iter()
            .zip(&sb)
            .map(|((ma, ka), (mb, kb))| {
                // How many standard errors each statistic stands from zero
                // in the set that shows it less: the sign comes from the
                // clearer one.
                let by_mean = ma.abs().min(mb.abs()) * n.sqrt();
                let by_skew = ka.abs().min(kb.abs()) / (6.0 / n).sqrt();
                let agree = if by_mean >= by_skew { ma * mb } else { ka * kb };
                (if agree < 0.0 { -1.0 } else { 1.0 }, by_mean.max(by_skew))
            })
            .unzip();
        Pairing {
            dim,
            ours: ua,
            theirs: ub,
            signs,
            clear,
        }
    }

    /// The map that takes each of their axes to the paired axis of ours:
    /// `Σᵢ dᵢ uᵢ vᵢᵀ`, `dim x dim` by rows.
    fn map(&self) -> Vec<f64> {
        let dim = self.dim;
        let mut map = vec![0.0; dim * dim];
        for (i, d) in self.signs.iter().enumerate() {
            let (u, v) = (&self.ours[i * dim..(i + 1) * dim], &self.theirs[i * dim..(i + 1) * dim]);
            for (r, ur) in u.iter().enumerate() {
                let x = d * ur;
                for (m, vc) in map[r * dim..(r + 1) * dim].iter_mut().zip(v) {
                    *m += x * vc;
                }
            }
        }
        map
    }

    /// The pairing's map refined by nearest neighbours, `dim x dim` by rows.
    ///
    /// Two eigenvectors of nearly equal eigenvalues are told apart by
    /// sampling error, not by the corpus, so the pairing is right only on the
    /// axes of clearly larger variance than their neighbours'. It is enough to
    /// start from. Each of the two sets' vectors, taken to unit length, is
    /// read in its own set's [`REFINED_AXES`] axes of largest variance. Each
    /// pass takes their vectors through the map between the two sets' axes,
    /// pairs a vector of theirs with one of ours where each is the other's
    /// nearest, and makes the next map the rotation that carries the pairs
    /// onto each other most closely, each weighted by its margin
    /// (orthogonal Procrustes: the orthogonal factor of `Σ wₖ oₖ tₖᵀ` over
    /// the pairs, `wₖ` the pair's margin, [`Start::pass`]). When the passes
    /// pair the same vectors twice running, or after [`REFINE_PASSES`], the
    /// map between the axes is taken back into the components.
    ///
    /// The map starts as the pairing's, axis to signed axis. A wrong sign on
    /// an axis of large variance is a reflection no pass undoes, so where the
    /// pairing could not read the sign of one of the [`SIGNED_AXES`] axes of
    /// largest variance clearly, [`SIGN_CLEAR`] standard errors or more, the
    /// refinement starts from each choice of those signs, the
    /// [`SIGN_SEARCH`] least clear at most. Every start makes [`FIRST_CUT`]
    /// passes, the half that pair the most go on to twice as many, and so on
    /// until one is left or the next cut would be past the cap, and the
    /// refinement keeps the map that ends with the most pairs. Nothing in
    /// that choice reads a plaintext.
    ///
    /// In a corpus of documents some of whose passages each set holds, a
    /// passage's nearest in the other set, once the map is near enough, is
    /// another passage of its document, and each pass pairs more of them.
    ///
    /// Returns the map and how many starts its search made
    /// ([`BetaRow::starts`]).
    fn refined(&self, ours: &Vectors, theirs: &Vectors) -> (Vec<f64>, usize) {
        let search = self.search(ours, theirs);
        (self.components(&search.starts[search.best].q), search.starts.len())
    }

    /// [`Pairing::refined`]'s search over `ours` and `theirs`: every start,
    /// halved as they run, and the one whose map it keeps.
    fn search(&self, ours: &Vectors, theirs: &Vectors) -> Search {
        let (po, pt) = self.projected(ours, theirs);
        let mut starts = self.starts();
        // Every start runs to the first cut; at each cut the half that pair
        // the most go on, to a cut twice as far, until one is left or the
        // next cut is past the cap. A start settled before a cut keeps its
        // pairs and makes no more passes.
        let mut alive: Vec<usize> = (0..starts.len()).collect();
        let mut cut = FIRST_CUT;
        while alive.len() > 1 && cut < REFINE_PASSES {
            for &i in &alive {
                starts[i].pass(&po, &pt, cut);
            }
            // The most pairs first, and of equal pairs the earlier start,
            // the signs as read first.
            alive.sort_by(|&a, &b| starts[b].pairs().cmp(&starts[a].pairs()).then(a.cmp(&b)));
            alive.truncate(alive.len().div_ceil(2));
            alive.sort_unstable();
            cut *= 2;
        }
        for &i in &alive {
            starts[i].pass(&po, &pt, REFINE_PASSES);
        }
        // The signs as read first, so that a tie keeps them: `alive` is in
        // the starts' order, and there is always one start.
        let mut best = alive[0];
        for &i in &alive[1..] {
            if starts[i].pairs() > starts[best].pairs() {
                best = i;
            }
        }
        Search { starts, best }
    }

    /// The map between the two sets' axes, `q`, `r x r` by rows, taken back
    /// into the components: `dim x dim` by rows.
    fn components(&self, q: &[f64]) -> Vec<f64> {
        let dim = self.dim;
        let r = REFINED_AXES.min(dim);
        let (ua, ub) = (&self.ours[..r * dim], &self.theirs[..r * dim]);
        // The components' map is `Uᵣᵀ Q Vᵣ`: `Q Vᵣ` first, `r x dim`.
        let mut qv = vec![0.0; r * dim];
        for (row, qk) in qv.chunks_mut(dim).zip(q.chunks(r)) {
            for (qkl, v) in qk.iter().zip(ub.chunks(dim)) {
                for (x, vl) in row.iter_mut().zip(v) {
                    *x += qkl * vl;
                }
            }
        }
        let mut map = vec![0.0; dim * dim];
        for (u, qvk) in ua.chunks(dim).zip(qv.chunks(dim)) {
            for (row, ui) in map.chunks_mut(dim).zip(u) {
                for (m, x) in row.iter_mut().zip(qvk) {
                    *m += ui * x;
                }
            }
        }
        map
    }

    /// Each set's vectors at unit length, read in its own set's
    /// [`REFINED_AXES`] axes of largest variance: what the refinement pairs.
    fn projected(&self, ours: &Vectors, theirs: &Vectors) -> (Vectors, Vectors) {
        let r = REFINED_AXES.min(self.dim);
        let (ua, ub) = (&self.ours[..r * self.dim], &self.theirs[..r * self.dim]);
        (project(&unit_rows(ours), ua, r), project(&unit_rows(theirs), ub, r))
    }

    /// The refinement's starts, the signs as read first: one for each choice
    /// of the signs it could not read clearly among the [`SIGNED_AXES`] axes
    /// of largest variance, the [`SIGN_SEARCH`] least clear at most.
    fn starts(&self) -> Vec<Start> {
        let r = REFINED_AXES.min(self.dim);
        let mut unclear: Vec<usize> = (0..SIGNED_AXES.min(r)).filter(|&i| self.clear[i] < SIGN_CLEAR).collect();
        unclear.sort_by(|&x, &y| self.clear[x].total_cmp(&self.clear[y]).then(x.cmp(&y)));
        unclear.truncate(SIGN_SEARCH);
        (0..1usize << unclear.len())
            .map(|flips| {
                let mut signs = self.signs[..r].to_vec();
                for (bit, &i) in unclear.iter().enumerate() {
                    if flips >> bit & 1 == 1 {
                        signs[i] = -signs[i];
                    }
                }
                Start::new(&signs)
            })
            .collect()
    }
}

/// [`Pairing::search`]'s starts, each as far as it ran, and the one whose
/// map the refinement keeps.
struct Search {
    /// One start for each choice of the signs the pairing could not read,
    /// the signs as read first.
    starts: Vec<Start>,
    /// The start that ended with the most pairs among those the search kept
    /// to the end.
    best: usize,
}

/// One start of [`Pairing::refined`]'s search over the two sets, each read
/// in its own `r` axes: the map between the axes, `r x r` by rows, the pairs
/// it was last fitted to, how many passes it has made, and whether its pairs
/// have stopped changing.
struct Start {
    q: Vec<f64>,
    last: Vec<(usize, usize)>,
    passes: usize,
    settled: bool,
}

impl Start {
    /// A start from the map that takes each of their axes to ours with
    /// `signs`.
    fn new(signs: &[f64]) -> Start {
        let r = signs.len();
        Start {
            q: (0..r * r)
                .map(|i| if i / r == i % r { signs[i / r] } else { 0.0 })
                .collect(),
            last: Vec::new(),
            passes: 0,
            settled: false,
        }
    }

    /// Pass over `ours` and `theirs` until the pairs stop changing or `to`
    /// passes are made in all. Each pass pairs the vectors that are each
    /// other's nearest under the map and fits the next map to those pairs,
    /// each weighted by its margin ([`mutual_nearest`]); one that pairs the
    /// same vectors as the pass before, or none, fits nothing, and the start
    /// is settled.
    ///
    /// The weights are what lets a start line up. Under a map that is not
    /// yet right most pairs are each other's nearest by accident, and they
    /// were found under that map, so a fit that weighs every pair alike
    /// carries them into the next one and they hold it near where it was. A
    /// pair of passages of one document stands further above the other
    /// vectors its two lie near, so weighted by its margin it carries the
    /// fit. Where no pair stands above anything, as when the other set holds
    /// one vector, every pair weighs the same.
    fn pass(&mut self, ours: &Vectors, theirs: &Vectors, to: usize) {
        let r = ours.dim;
        while !self.settled && self.passes < to {
            self.passes += 1;
            let Paired { pairs, margins } = mutual_nearest(ours, &apply(&self.q, theirs));
            if pairs.is_empty() || pairs == self.last {
                self.settled = true;
                continue;
            }
            let total: f64 = margins.iter().sum();
            let alike = !(total > 0.0 && total.is_finite());
            let mut c = vec![0.0; r * r];
            for (&(o, t), &margin) in pairs.iter().zip(&margins) {
                let weight = if alike { 1.0 } else { margin };
                let (x, y) = (ours.row(o), theirs.row(t));
                for (row, xk) in c.chunks_mut(r).zip(x) {
                    let wx = weight * xk;
                    for (ckl, yl) in row.iter_mut().zip(y) {
                        *ckl += wx * yl;
                    }
                }
            }
            self.q = orthogonal_factor(&c, r);
            self.last = pairs;
        }
    }

    /// How many pairs its map was last fitted to.
    fn pairs(&self) -> usize {
        self.last.len()
    }
}

/// Every row of `v` at unit length; a row of no length stays as it is.
fn unit_rows(v: &Vectors) -> Vectors {
    let mut out = v.clone();
    for row in out.data.chunks_mut(v.dim.max(1)) {
        let n = norm(row);
        if n > 0.0 && n.is_finite() {
            row.iter_mut().for_each(|x| *x /= n);
        }
    }
    out
}

/// Every row of `v` read along each of `r` unit `axes`, the rows of an
/// `r x dim` matrix: an `r`-component vector per row.
fn project(v: &Vectors, axes: &[f64], r: usize) -> Vectors {
    let dim = v.dim;
    let mut data = Vec::with_capacity(v.len() * r);
    for i in 0..v.len() {
        let row = v.row(i);
        data.extend(axes.chunks(dim.max(1)).map(|axis| dot(axis, row)));
    }
    Vectors { dim: r, data }
}

/// `C (CᵀC)^(-1/2)`: the orthogonal factor of the `n x n` matrix `c` by
/// rows, the orthogonal matrix nearest it, read from the eigenvectors of
/// `CᵀC`. A direction `C` does not reach, an eigenvalue of `CᵀC` too small
/// against its largest to invert, is left out, so the factor maps it to
/// nothing.
fn orthogonal_factor(c: &[f64], n: usize) -> Vec<f64> {
    let mut ctc = vec![0.0; n * n];
    for row in c.chunks(n) {
        for (i, ci) in row.iter().enumerate() {
            for (s, cj) in ctc[i * n..(i + 1) * n].iter_mut().zip(row) {
                *s += ci * cj;
            }
        }
    }
    let (values, vectors) = symmetric_eigen(&ctc, n);
    let floor = values.first().copied().unwrap_or(0.0) * f64::EPSILON * n as f64;
    // `(CᵀC)^(-1/2) = Σₘ λₘ^(-1/2) vₘ vₘᵀ`.
    let mut w = vec![0.0; n * n];
    for (value, v) in values.iter().zip(vectors.chunks(n)) {
        if !(*value > floor && value.is_finite()) {
            continue;
        }
        let f = 1.0 / value.sqrt();
        for (row, vi) in w.chunks_mut(n).zip(v) {
            let x = f * vi;
            for (wij, vj) in row.iter_mut().zip(v) {
                *wij += x * vj;
            }
        }
    }
    let mut out = vec![0.0; n * n];
    for (orow, crow) in out.chunks_mut(n).zip(c.chunks(n)) {
        for (ck, wrow) in crow.iter().zip(w.chunks(n)) {
            for (o, wkj) in orow.iter_mut().zip(wrow) {
                *o += ck * wkj;
            }
        }
    }
    out
}

/// What [`mutual_nearest`] finds: the pairs, and each one's margin.
struct Paired {
    /// `(row of ours, row of theirs)`, in the order of their rows.
    pairs: Vec<(usize, usize)>,
    /// How far each pair's score stands above the [`MARGIN_RANK`]th best
    /// score either of its two vectors has in the other set.
    margins: Vec<f64>,
}

/// The pairs `(row of ours, row of theirs)` where each is the other's
/// nearest by dot product, in the order of their rows; a tie goes to the
/// smaller row. Each pair's margin is how far its score stands above the
/// [`MARGIN_RANK`]th best score of the row of ours against theirs, or of the
/// row of theirs against ours, whichever is higher; where the other set holds
/// fewer vectors, the last of them. The rows of theirs are shared among the
/// machine's threads, each finding its rows' best scores against ours and,
/// for every row of ours, its best scores against its rows; every dot
/// product is the same whichever thread takes it, so the pairs and their
/// margins are the same on every machine.
fn mutual_nearest(ours: &Vectors, theirs: &Vectors) -> Paired {
    let (n, m) = (ours.len(), theirs.len());
    let mut paired = Paired {
        pairs: Vec::new(),
        margins: Vec::new(),
    };
    if n == 0 || m == 0 {
        return paired;
    }
    let threads = std::thread::available_parallelism().map_or(1, |t| t.get()).clamp(1, m);
    let per = m.div_ceil(threads);
    // Each thread's rows of theirs' best against ours, and its rows' best
    // against each of ours.
    let parts: Vec<(Vec<Nearest>, Vec<Nearest>)> = std::thread::scope(|s| {
        let handles: Vec<_> = (0..m)
            .step_by(per)
            .map(|from| s.spawn(move || nearest_block(ours, theirs, from, (from + per).min(m))))
            .collect();
        handles.into_iter().map(|h| h.join().expect("a nearest-neighbour thread panicked")).collect()
    });
    let mut theirs_nearest = Vec::with_capacity(m);
    let mut ours_nearest = vec![Nearest::NONE; n];
    for (rows, columns) in parts {
        theirs_nearest.extend(rows);
        // In the threads' order: an earlier thread's rows are the smaller.
        for (best, column) in ours_nearest.iter_mut().zip(&columns) {
            best.merge(column);
        }
    }
    for (t, near) in theirs_nearest.iter().enumerate() {
        let back = &ours_nearest[near.row];
        if back.row == t {
            paired.pairs.push((near.row, t));
            paired.margins.push(near.scores[0] - near.floor().max(back.floor()));
        }
    }
    paired
}

/// One vector's best scores against the rows of another set, largest first,
/// [`MARGIN_RANK`] of them at most, and the row that scored the first.
#[derive(Debug, Clone, Copy)]
struct Nearest {
    scores: [f64; MARGIN_RANK],
    row: usize,
}

impl Nearest {
    /// Before any score is seen.
    const NONE: Nearest = Nearest {
        scores: [f64::NEG_INFINITY; MARGIN_RANK],
        row: 0,
    };

    /// `score` against `row` seen. Only a score above the first takes its
    /// row, so of equal scores the row seen first keeps it.
    fn see(&mut self, score: f64, row: usize) {
        // Not above the last kept: a score equal to it changes no score
        // kept, and NaN is never kept.
        if score.is_nan() || score <= self.scores[MARGIN_RANK - 1] {
            return;
        }
        if score > self.scores[0] {
            self.row = row;
        }
        let mut at = MARGIN_RANK - 1;
        while at > 0 && self.scores[at - 1] < score {
            self.scores[at] = self.scores[at - 1];
            at -= 1;
        }
        self.scores[at] = score;
    }

    /// The scores another block of rows gave, seen after these: the rows of
    /// `later` are all above those already seen.
    fn merge(&mut self, later: &Nearest) {
        self.see(later.scores[0], later.row);
        for &score in &later.scores[1..] {
            self.see(score, later.row);
        }
    }

    /// The score a pair must stand above: the [`MARGIN_RANK`]th best, or,
    /// where fewer rows were scored, the last.
    fn floor(&self) -> f64 {
        self.scores.iter().rev().copied().find(|s| s.is_finite()).unwrap_or(self.scores[0])
    }
}

/// [`mutual_nearest`]'s work for rows `from..to` of theirs: each one's best
/// scores against ours, and each row of ours' best scores against them. A
/// block of rows of theirs is held while every row of ours passes by it
/// once.
fn nearest_block(ours: &Vectors, theirs: &Vectors, from: usize, to: usize) -> (Vec<Nearest>, Vec<Nearest>) {
    const BLOCK: usize = 16;
    let mut rows = vec![Nearest::NONE; to - from];
    let mut columns = vec![Nearest::NONE; ours.len()];
    for start in (from..to).step_by(BLOCK) {
        let end = (start + BLOCK).min(to);
        for (o, column) in columns.iter_mut().enumerate() {
            let x = ours.row(o);
            for t in start..end {
                let score = quick_dot(x, theirs.row(t));
                rows[t - from].see(score, o);
                column.see(score, t);
            }
        }
    }
    (rows, columns)
}

/// A dot product summed in four lanes, which the compiler keeps in vector
/// registers where [`dot`]'s one running sum cannot be: the nearest-neighbour
/// passes take `n²` of them.
fn quick_dot(a: &[f64], b: &[f64]) -> f64 {
    let mut lanes = [0.0; 4];
    let (ca, cb) = (a.chunks_exact(4), b.chunks_exact(4));
    let (ra, rb) = (ca.remainder(), cb.remainder());
    for (x, y) in ca.zip(cb) {
        for ((lane, xl), yl) in lanes.iter_mut().zip(x).zip(y) {
            *lane += xl * yl;
        }
    }
    let tail: f64 = ra.iter().zip(rb).map(|(x, y)| x * y).sum();
    (lanes[0] + lanes[1]) + (lanes[2] + lanes[3]) + tail
}

/// The shape of a set along each of `axes` (unit vectors, the rows of a
/// `dim x dim` matrix): the set's mean along the axis and its skewness along
/// it, each in units of its spread along the axis, so that a key's scale
/// cancels. `(0, 0)` along an axis it does not spread on.
fn axis_shape(v: &Vectors, mean: &[f64], axes: &[f64]) -> Vec<(f64, f64)> {
    let dim = v.dim;
    let (mut m2, mut m3) = (vec![0.0; dim], vec![0.0; dim]);
    let mut centred = vec![0.0; dim];
    for i in 0..v.len() {
        for ((c, x), m) in centred.iter_mut().zip(v.row(i)).zip(mean) {
            *c = x - m;
        }
        for (axis, (s2, s3)) in axes.chunks(dim.max(1)).zip(m2.iter_mut().zip(m3.iter_mut())) {
            let p = dot(axis, &centred);
            *s2 += p * p;
            *s3 += p * p * p;
        }
    }
    let rows = v.len().max(1) as f64;
    axes.chunks(dim.max(1))
        .zip(m2.iter().zip(&m3))
        .map(|(axis, (s2, s3))| {
            let spread = (s2 / rows).sqrt();
            if spread > 0.0 && spread.is_finite() {
                (dot(axis, mean) / spread, s3 / rows / (spread * spread * spread))
            } else {
                (0.0, 0.0)
            }
        })
        .collect()
}

/// The eigenvalues of a symmetric `n x n` matrix by rows, largest first,
/// and its unit eigenvectors as the rows of an `n x n` matrix in the same
/// order: Householder's reduction to a tridiagonal matrix, then the QL
/// method with implicit shifts, as JAMA writes them (from EISPACK's `tred2`
/// and `tql2`).
fn symmetric_eigen(a: &[f64], n: usize) -> (Vec<f64>, Vec<f64>) {
    if n == 0 {
        return (Vec::new(), Vec::new());
    }
    let mut v = a.to_vec();
    let (mut d, mut e) = (vec![0.0; n], vec![0.0; n]);
    tred2(&mut v, &mut d, &mut e, n);
    // The QL steps rotate pairs of the reduction's COLUMNS; held as the rows
    // of its transpose, each rotation reads and writes two contiguous rows.
    let mut w = vec![0.0; n * n];
    for i in 0..n {
        for j in 0..n {
            w[j * n + i] = v[i * n + j];
        }
    }
    tql2(&mut w, &mut d, &mut e, n);
    let mut order: Vec<usize> = (0..n).collect();
    order.sort_by(|&x, &y| d[y].total_cmp(&d[x]));
    let mut vectors = Vec::with_capacity(n * n);
    for &i in &order {
        vectors.extend_from_slice(&w[i * n..(i + 1) * n]);
    }
    (order.iter().map(|&i| d[i]).collect(), vectors)
}

/// JAMA's `tred2`: `v`, a symmetric `n x n` matrix by rows, reduced to
/// tridiagonal form, `d` its diagonal and `e` its subdiagonal, with `v`
/// left holding the orthogonal transformation. Written in the original's
/// indices, so that it can be read against it line for line.
#[allow(clippy::needless_range_loop)]
fn tred2(v: &mut [f64], d: &mut [f64], e: &mut [f64], n: usize) {
    let at = |i: usize, j: usize| i * n + j;
    for j in 0..n {
        d[j] = v[at(n - 1, j)];
    }
    for i in (1..n).rev() {
        // Scaled against underflow and overflow.
        let mut scale = 0.0;
        let mut h = 0.0;
        for k in 0..i {
            scale += d[k].abs();
        }
        if scale == 0.0 {
            e[i] = d[i - 1];
            for j in 0..i {
                d[j] = v[at(i - 1, j)];
                v[at(i, j)] = 0.0;
                v[at(j, i)] = 0.0;
            }
        } else {
            // The Householder vector.
            for k in 0..i {
                d[k] /= scale;
                h += d[k] * d[k];
            }
            let mut f = d[i - 1];
            let mut g = h.sqrt();
            if f > 0.0 {
                g = -g;
            }
            e[i] = scale * g;
            h -= f * g;
            d[i - 1] = f - g;
            for j in 0..i {
                e[j] = 0.0;
            }
            // The similarity transformation, applied to the columns left.
            for j in 0..i {
                f = d[j];
                v[at(j, i)] = f;
                g = e[j] + v[at(j, j)] * f;
                for k in j + 1..i {
                    g += v[at(k, j)] * d[k];
                    e[k] += v[at(k, j)] * f;
                }
                e[j] = g;
            }
            f = 0.0;
            for j in 0..i {
                e[j] /= h;
                f += e[j] * d[j];
            }
            let hh = f / (h + h);
            for j in 0..i {
                e[j] -= hh * d[j];
            }
            for j in 0..i {
                f = d[j];
                g = e[j];
                for k in j..i {
                    v[at(k, j)] -= f * e[k] + g * d[k];
                }
                d[j] = v[at(i - 1, j)];
                v[at(i, j)] = 0.0;
            }
        }
        d[i] = h;
    }
    // The transformations, accumulated.
    for i in 0..n - 1 {
        v[at(n - 1, i)] = v[at(i, i)];
        v[at(i, i)] = 1.0;
        let h = d[i + 1];
        if h != 0.0 {
            for k in 0..=i {
                d[k] = v[at(k, i + 1)] / h;
            }
            for j in 0..=i {
                let mut g = 0.0;
                for k in 0..=i {
                    g += v[at(k, i + 1)] * v[at(k, j)];
                }
                for k in 0..=i {
                    v[at(k, j)] -= g * d[k];
                }
            }
        }
        for k in 0..=i {
            v[at(k, i + 1)] = 0.0;
        }
    }
    for j in 0..n {
        d[j] = v[at(n - 1, j)];
        v[at(n - 1, j)] = 0.0;
    }
    v[at(n - 1, n - 1)] = 1.0;
    e[0] = 0.0;
}

/// JAMA's `tql2`: the tridiagonal `d`, `e` from [`tred2`] diagonalised by
/// the QL method with implicit shifts, `d` left holding the eigenvalues and
/// row `i` of `w`, the transpose of `tred2`'s transformation, eigenvalue
/// `d[i]`'s eigenvector. In the original's indices, as [`tred2`] is.
#[allow(clippy::needless_range_loop)]
fn tql2(w: &mut [f64], d: &mut [f64], e: &mut [f64], n: usize) {
    for i in 1..n {
        e[i - 1] = e[i];
    }
    e[n - 1] = 0.0;
    let mut f = 0.0;
    let mut tst1: f64 = 0.0;
    let eps = f64::EPSILON;
    for l in 0..n {
        // The next small subdiagonal element; `e[n - 1]` is 0, so there is one.
        tst1 = tst1.max(d[l].abs() + e[l].abs());
        let mut m = l;
        while m < n {
            if e[m].abs() <= eps * tst1 {
                break;
            }
            m += 1;
        }
        // Iterated until `d[l]` is an eigenvalue.
        if m > l {
            loop {
                let g = d[l];
                let mut p = (d[l + 1] - g) / (2.0 * e[l]);
                let mut r = p.hypot(1.0);
                if p < 0.0 {
                    r = -r;
                }
                d[l] = e[l] / (p + r);
                d[l + 1] = e[l] * (p + r);
                let dl1 = d[l + 1];
                let mut h = g - d[l];
                for i in l + 2..n {
                    d[i] -= h;
                }
                f += h;
                // The implicit QL transformation.
                p = d[m];
                let mut c = 1.0;
                let mut c2 = c;
                let mut c3 = c;
                let el1 = e[l + 1];
                let mut s = 0.0;
                let mut s2 = 0.0;
                for i in (l..m).rev() {
                    c3 = c2;
                    c2 = c;
                    s2 = s;
                    let g = c * e[i];
                    h = c * p;
                    r = p.hypot(e[i]);
                    e[i + 1] = s * r;
                    s = e[i] / r;
                    c = p / r;
                    p = c * d[i] - s * g;
                    d[i + 1] = h + s * (c * g + s * d[i]);
                    let (lo, hi) = w.split_at_mut((i + 1) * n);
                    for (x, y) in lo[i * n..].iter_mut().zip(hi[..n].iter_mut()) {
                        let held = *y;
                        *y = s * *x + c * held;
                        *x = c * *x - s * held;
                    }
                }
                p = -s * s2 * c3 * el1 * e[l] / dl1;
                e[l] = s * p;
                d[l] = c * p;
                if e[l].abs() <= eps * tst1 {
                    break;
                }
            }
        }
        d[l] += f;
        e[l] = 0.0;
    }
}

/// Each component's signature in a [`Moments`] covariance: its variance, then the
/// magnitudes of its covariances with every other component, largest first.
/// A reordering of the components moves the signatures without changing
/// one, so one component under two keys has nearly one signature when the
/// two sets come from one distribution.
fn signatures(cov: &[f64], dim: usize) -> Vec<Vec<f64>> {
    (0..dim)
        .map(|a| {
            let row = &cov[a * dim..(a + 1) * dim];
            let mut others: Vec<f64> = (0..dim).filter(|&b| b != a).map(|b| row[b].abs()).collect();
            others.sort_by(|x, y| y.total_cmp(x));
            std::iter::once(row[a]).chain(others).collect()
        })
        .collect()
}

/// The assignment of least total cost over an `n x n` matrix of finite
/// costs, by rows: `out[i]` is the column row `i` is assigned. Kuhn and
/// Munkres's method with potentials, a shortest augmenting path per row,
/// in `O(n³)`.
fn assignment(cost: &[f64], n: usize) -> Vec<usize> {
    // One-based, with column 0 the augmenting path's start: `owner[j]` is
    // the row column `j` is assigned, 0 for none.
    let (mut u, mut v) = (vec![0.0; n + 1], vec![0.0; n + 1]);
    let (mut owner, mut way) = (vec![0usize; n + 1], vec![0usize; n + 1]);
    for row in 1..=n {
        owner[0] = row;
        let mut j0 = 0;
        let mut least = vec![f64::INFINITY; n + 1];
        let mut used = vec![false; n + 1];
        loop {
            used[j0] = true;
            let i0 = owner[j0];
            let (mut delta, mut j1) = (f64::INFINITY, 0);
            for j in 1..=n {
                if used[j] {
                    continue;
                }
                let reduced = cost[(i0 - 1) * n + j - 1] - u[i0] - v[j];
                if reduced < least[j] {
                    least[j] = reduced;
                    way[j] = j0;
                }
                if least[j] < delta {
                    delta = least[j];
                    j1 = j;
                }
            }
            // With every cost finite an unused column always offers a finite
            // reduced cost. A non-finite one would leave none, and the row
            // is then left unassigned (to column 0) rather than looped on.
            if j1 == 0 {
                j0 = 0;
                break;
            }
            for j in 0..=n {
                if used[j] {
                    u[owner[j]] += delta;
                    v[j] -= delta;
                } else {
                    least[j] -= delta;
                }
            }
            j0 = j1;
            if owner[j0] == 0 {
                break;
            }
        }
        while j0 != 0 {
            let j1 = way[j0];
            owner[j0] = owner[j1];
            j0 = j1;
        }
    }
    let mut out = vec![0; n];
    for j in 1..=n {
        if owner[j] > 0 {
            out[owner[j] - 1] = j - 1;
        }
    }
    out
}

/// The mean cosine between each row of `a` and the same row of `b`.
fn mean_cosine(a: &Vectors, b: &Vectors) -> f64 {
    let sum: f64 = (0..a.len()).map(|i| cosine(a.row(i), b.row(i))).sum();
    sum / a.len().max(1) as f64
}

/// The known-plaintext attack: from the first `pairs` rows' plaintexts and
/// ciphertexts, recover the rows after them, and return the mean cosine of
/// each recovered vector to its plaintext.
///
/// The attacker fits the linear map from ciphertext to plaintext by ridge
/// regression, in its dual form, so the system solved is `pairs x pairs`
/// whatever the dimension: `m̂ = Xᵀ (C Cᵀ + εI)⁻¹ C c`, with `X` and `C` the
/// known plaintexts and ciphertexts as rows. The attacker needs no knowledge
/// of the key's form beyond its being linear.
fn recover(plain: &Vectors, sealed: &Vectors, pairs: usize) -> Result<f64, String> {
    let mut gram = vec![0.0; pairs * pairs];
    for a in 0..pairs {
        for b in 0..=a {
            let v = dot(sealed.row(a), sealed.row(b));
            gram[a * pairs + b] = v;
            gram[b * pairs + a] = v;
        }
    }
    let trace: f64 = (0..pairs).map(|a| gram[a * pairs + a]).sum();
    let ridge = RIDGE * trace / pairs as f64;
    for a in 0..pairs {
        gram[a * pairs + a] += ridge;
    }
    if !cholesky(&mut gram, pairs) {
        return Err(format!("the {pairs} known pairs' Gram matrix is not positive definite"));
    }
    let end = (pairs + RECOVERED_ROWS).min(plain.len());
    let mut total = 0.0;
    let mut m = vec![0.0; plain.dim];
    for i in pairs..end {
        let c = sealed.row(i);
        let mut w: Vec<f64> = (0..pairs).map(|t| dot(sealed.row(t), c)).collect();
        cholesky_solve(&gram, pairs, &mut w);
        m.iter_mut().for_each(|x| *x = 0.0);
        for (t, wt) in w.iter().enumerate() {
            for (x, y) in m.iter_mut().zip(plain.row(t)) {
                *x += wt * y;
            }
        }
        total += cosine(&m, plain.row(i));
    }
    Ok(total / (end - pairs) as f64)
}

/// `a`, an `n x n` symmetric matrix by rows, replaced in its lower triangle
/// by its Cholesky factor. `false` when it is not positive definite.
fn cholesky(a: &mut [f64], n: usize) -> bool {
    for j in 0..n {
        let d = a[j * n + j] - (0..j).map(|p| a[j * n + p] * a[j * n + p]).sum::<f64>();
        if d.is_nan() || d <= 0.0 {
            return false;
        }
        let d = d.sqrt();
        a[j * n + j] = d;
        for i in j + 1..n {
            let s = a[i * n + j] - (0..j).map(|p| a[i * n + p] * a[j * n + p]).sum::<f64>();
            a[i * n + j] = s / d;
        }
    }
    true
}

/// `b` replaced by `x` with `L Lᵀ x = b`, `L` the lower triangle of `l`.
fn cholesky_solve(l: &[f64], n: usize, b: &mut [f64]) {
    for i in 0..n {
        let s = b[i] - (0..i).map(|p| l[i * n + p] * b[p]).sum::<f64>();
        b[i] = s / l[i * n + i];
    }
    for i in (0..n).rev() {
        let s = b[i] - (i + 1..n).map(|p| l[p * n + i] * b[p]).sum::<f64>();
        b[i] = s / l[i * n + i];
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_cholesky_solve_inverts_what_it_factored() {
        let mut a = vec![4.0, 2.0, 0.6, 2.0, 5.0, 1.0, 0.6, 1.0, 3.0];
        let orig = a.clone();
        assert!(cholesky(&mut a, 3));
        let x = [1.0, -2.0, 0.5];
        let mut b: Vec<f64> = (0..3).map(|i| (0..3).map(|j| orig[i * 3 + j] * x[j]).sum()).collect();
        cholesky_solve(&a, 3, &mut b);
        for (got, want) in b.iter().zip(x) {
            assert!((got - want).abs() < 1e-12, "{b:?}");
        }
        assert!(!cholesky(&mut [1.0, 2.0, 2.0, 1.0], 2), "an indefinite matrix factored");
    }

    #[test]
    fn a_perturbation_lies_in_its_ball_and_grows_with_beta() {
        let key = Key::derive(5, 64, KeyForm::Permutation);
        for nonce in 0..100 {
            let one = key.perturbation(64, 1.0, nonce);
            let two = key.perturbation(64, 2.0, nonce);
            assert!(norm(&one) <= key.scale() / 4.0 + 1e-12);
            for (a, b) in one.iter().zip(&two) {
                assert!((2.0 * a - b).abs() < 1e-12);
            }
        }
    }

    #[test]
    fn the_stand_in_is_vecrecalls_corpus_normalised() {
        // vecrecall draws its low-rank corpus and its queries by calling
        // `lowrank` and `query_seed`, so this is its corpus by construction.
        let c = Corpus::stand_in(50, 8, 3, 9, 5).expect("generated");
        let (raw, asked) = (lowrank(50, 8, 3, 9, 9), lowrank(5, 8, 3, 9, query_seed(9)));
        for (got, want) in [(&c.base, &raw), (&c.queries, &asked)] {
            assert_eq!(got.len(), want.len());
            for i in 0..want.len() {
                let (a, b) = (got.row(i), want.row(i));
                assert!((norm(a) - 1.0).abs() < 1e-12);
                assert!((cosine(a, b) - 1.0).abs() < 1e-12);
            }
        }
    }

    #[test]
    fn a_paragraphs_nearest_neighbour_is_a_paragraph_of_its_own_article() {
        // The test corpus of articles: what the eigenvector observer's
        // refinement pairs is passages of one document in both tenants' sets.
        let (c, owner) = articles_dealt(1000, 32, 8, 10, 7, 40).expect("generated");
        let (base, n) = (&c.base, c.base.len());
        assert_eq!((n, c.queries.len(), owner.len()), (1000, 40, 1040));
        for i in 0..n {
            let nearest = (0..n)
                .filter(|&j| j != i)
                .max_by(|&a, &b| dot(base.row(i), base.row(a)).total_cmp(&dot(base.row(i), base.row(b))))
                .expect("other rows");
            assert_eq!(
                owner[nearest], owner[i],
                "row {i} of article {} lies nearest row {nearest}, of article {}",
                owner[i], owner[nearest]
            );
        }
        // 1,040 paragraphs, ten to each of 104 articles.
        let mut counts = vec![0usize; 1040usize.div_ceil(10)];
        owner.iter().for_each(|&a| counts[a] += 1);
        assert!(counts.iter().all(|&c| c == 10), "{counts:?}");
    }

    #[test]
    fn the_assignment_is_the_least_costly_of_every_permutation() {
        assert_eq!(assignment(&[4.0, 1.0, 3.0, 2.0, 0.0, 5.0, 3.0, 2.0, 2.0], 3), [1, 0, 2]);
        // Against every permutation of six, over seeded costs.
        let n = 6;
        let total = |cost: &[f64], p: &[usize]| p.iter().enumerate().map(|(i, j)| cost[i * n + j]).sum::<f64>();
        // Every permutation of 0..i+1 is one of 0..i with i inserted.
        let mut every: Vec<Vec<usize>> = vec![vec![0]];
        for i in 1..n {
            every = every
                .into_iter()
                .flat_map(|p| {
                    (0..=i).map(move |at| {
                        let mut q = p.clone();
                        q.insert(at, i);
                        q
                    })
                })
                .collect();
        }
        assert_eq!(every.len(), 720);
        let mut s = Stream(3);
        for _ in 0..20 {
            let cost: Vec<f64> = (0..n * n).map(|_| s.unit()).collect();
            let got = assignment(&cost, n);
            let mut seen = got.clone();
            seen.sort_unstable();
            assert_eq!(seen, (0..n).collect::<Vec<_>>(), "not a permutation: {got:?}");
            let best = every.iter().map(|p| total(&cost, p)).fold(f64::INFINITY, f64::min);
            assert!((total(&cost, &got) - best).abs() < 1e-12, "{got:?} costs more than {best}");
        }
    }

    #[test]
    fn the_same_vectors_under_two_permuted_keys_are_matched_component_for_component() {
        let v = lowrank(400, 16, 4, 3, 3).normalised().expect("normalised");
        let (ours, theirs) = (Key::derive(1, 16, KeyForm::Permutation), Key::derive(2, 16, KeyForm::Permutation));
        let (Mix::Permutation(p), Mix::Permutation(q)) = (&ours.mix, &theirs.mix) else {
            panic!("permuted keys without permutations");
        };
        assert_ne!(p, q);
        let (a, b) = (moments(&ours.encrypt_all(&v, 0.0, 0)), moments(&theirs.encrypt_all(&v, 0.0, 0)));
        let matched = align(&a.cov, &b.cov, 16);
        for (j, m) in matched.iter().enumerate() {
            assert_eq!(q[*m], p[j], "component {j}: {matched:?}");
        }
        assert_eq!(rebuilt(&permutation_map(&matched), &ours.map_from(&theirs, 16), 16), 1.0);
    }

    #[test]
    fn the_symmetric_eigensolver_returns_unit_eigenvectors_largest_eigenvalue_first() {
        let n = 12;
        let mut s = Stream(17);
        let mut a = vec![0.0; n * n];
        for i in 0..n {
            for j in 0..=i {
                let x = s.uniform();
                a[i * n + j] = x;
                a[j * n + i] = x;
            }
        }
        let (values, vectors) = symmetric_eigen(&a, n);
        for w in values.windows(2) {
            assert!(w[0] >= w[1], "not largest first: {values:?}");
        }
        for (i, value) in values.iter().enumerate() {
            let v = &vectors[i * n..(i + 1) * n];
            for r in 0..n {
                let av = dot(&a[r * n..(r + 1) * n], v);
                assert!((av - value * v[r]).abs() < 1e-10, "A v != λ v for eigenvalue {i}: {values:?}");
            }
            for j in 0..n {
                let d = dot(v, &vectors[j * n..(j + 1) * n]);
                let want = if i == j { 1.0 } else { 0.0 };
                assert!((d - want).abs() < 1e-10, "eigenvectors {i} and {j} have dot {d}");
            }
        }
    }

    #[test]
    fn a_rotation_is_orthogonal_and_mixes_every_component() {
        for dim in [7, 32] {
            let key = Key::derive(3, dim, KeyForm::Rotation);
            let k = key.matrix(dim);
            for i in 0..dim {
                for j in 0..dim {
                    let d = dot(&k[i * dim..(i + 1) * dim], &k[j * dim..(j + 1) * dim]);
                    let want = if i == j { 1.0 } else { 0.0 };
                    assert!((d - want).abs() < 1e-12, "rows {i} and {j} of the rotation have dot {d}");
                }
                // Dense: no ciphertext component is mostly one plaintext
                // component, as every one of a permutation's is.
                let largest = k[i * dim..(i + 1) * dim].iter().map(|x| x.abs()).fold(0.0, f64::max);
                assert!(largest < 0.9, "row {i} of the rotation is {largest} one component");
            }
            assert_ne!(Key::derive(4, dim, KeyForm::Rotation).matrix(dim), k, "two seeds drew one rotation");
        }
    }

    #[test]
    fn the_same_vectors_under_two_keys_are_lined_up_by_their_eigenvectors() {
        // The eigenvector observer reads only what an orthogonal key carries
        // along, so given the same vectors under both keys, whose statistics
        // agree exactly, it finds the map the keys define, whether they
        // permute or rotate.
        let v = lowrank(400, 16, 4, 3, 3).normalised().expect("normalised");
        for form in [KeyForm::Permutation, KeyForm::Rotation] {
            let (ours, theirs) = (Key::derive(1, 16, form), Key::derive(2, 16, form));
            let (x, y) = (ours.encrypt_all(&v, 0.0, 0), theirs.encrypt_all(&v, 0.0, 0));
            let paired = eigen_align(&x, &y, &moments(&x), &moments(&y));
            let truth = ours.map_from(&theirs, 16);
            for j in 0..16 {
                let c = cosine(&paired[j * 16..(j + 1) * 16], &truth[j * 16..(j + 1) * 16]);
                assert!(c > 0.999, "{form:?}: row {j} of the observer's map is at cosine {c} to the keys'");
            }
        }
    }

    /// The two tenants' stored vectors as [`run`] hands them to the
    /// eigenvector observer at `beta` under rotated keys of `seed`: the
    /// corpus's first half under the corpus key, its second half under the
    /// other key.
    fn tenants(c: &Corpus, seed: u64, beta: f64) -> (Vectors, Vectors) {
        let (base, n, dim) = (&c.base, c.base.len(), c.base.dim);
        let half = n / 2;
        let key = Key::derive(seed, dim, KeyForm::Rotation);
        let other = Key::derive(splitmix(seed ^ OTHER_SALT), dim, KeyForm::Rotation);
        let ours = key.encrypt_all(base, beta, 0).rows(0, half);
        let theirs = other.encrypt_all(&base.rows(half, n), beta, half as u64);
        (ours, theirs)
    }

    /// Every start of the pairing's search run to [`REFINE_PASSES`] or until
    /// its pairs stop changing, as no bound would stop it.
    fn every_start_to_the_end(pairing: &Pairing, ours: &Vectors, theirs: &Vectors) -> Vec<Start> {
        let (po, pt) = pairing.projected(ours, theirs);
        let mut every = pairing.starts();
        for start in &mut every {
            start.pass(&po, &pt, REFINE_PASSES);
        }
        every
    }

    #[test]
    fn where_the_refinement_does_not_converge_its_search_of_sixteen_starts_makes_at_most_156_passes() {
        // The stand-in's latent factors are symmetric about zero, so the
        // pairing cannot read the signs of its largest axes and the
        // refinement searches 16 choices of them; on these two tenants some
        // of those starts never pair the same vectors twice running. The
        // search runs all 16 to pass 4, the 8 that pair the most on to pass
        // 8, the best 4 of those to pass 16 and the best 2 to the cap of 30:
        // at most 16 x 4 + 8 x 4 + 4 x 8 + 2 x 14 = 156 passes, where every
        // start run to the cap makes 16 x 30 = 480 at most.
        let (ours, theirs) = tenants(&Corpus::stand_in(1000, 32, 8, 7, 40).expect("generated"), 11, 0.0);
        let pairing = Pairing::read(&ours, &theirs, &moments(&ours), &moments(&theirs));
        let every = every_start_to_the_end(&pairing, &ours, &theirs);
        let unsettled = every.iter().filter(|s| !s.settled).count();
        let full: usize = every.iter().map(|s| s.passes).sum();
        assert!(
            unsettled > 0 && full > 156,
            "the stand-in's starts converge: {unsettled} of {} never settle, {full} passes in all",
            every.len()
        );
        let search = pairing.search(&ours, &theirs);
        let passes: usize = search.starts.iter().map(|s| s.passes).sum();
        assert_eq!(search.starts.len(), 16, "the stand-in's signs were read");
        assert!(
            passes <= 156,
            "the search of {} starts made {passes} passes, where every start run to the cap makes {full} and \
             {unsettled} of them never settle",
            search.starts.len()
        );
    }

    #[test]
    fn a_refinement_that_reads_every_sign_runs_its_one_start_until_its_pairs_stop_changing() {
        // Where the pairing reads every sign it needs there is one start, and
        // nothing bounds it short of the cap: the search is that start, run
        // as far as it goes, and its map is that start's. A row whose
        // `starts` is 1 comes from such a search.
        let (ours, theirs) = tenants(&Corpus::articles(1000, 32, 8, 10, 7, 40).expect("generated"), 11, 0.0);
        let mut pairing = Pairing::read(&ours, &theirs, &moments(&ours), &moments(&theirs));
        pairing.clear.iter_mut().for_each(|c| *c = f64::INFINITY);
        let lone = every_start_to_the_end(&pairing, &ours, &theirs);
        assert_eq!(lone.len(), 1);
        let search = pairing.search(&ours, &theirs);
        assert_eq!(search.starts.len(), 1);
        let one = &search.starts[search.best];
        assert_eq!((one.passes, one.pairs()), (lone[0].passes, lone[0].pairs()));
        assert!(
            pairing.refined(&ours, &theirs) == (pairing.components(&lone[0].q), 1),
            "the refined map is not its one start's"
        );
    }

    #[test]
    fn on_a_corpus_of_articles_the_bounded_search_ends_with_the_pairs_every_start_run_to_the_end_finds() {
        // The articles' tenants hold passages of the same documents. Here
        // the start the full search ends with is among the half that pair
        // the most at every cut, so the bound drops only starts the full
        // search would not have kept.
        for beta in [0.0, 0.5] {
            let (ours, theirs) = tenants(&Corpus::articles(1000, 32, 8, 10, 7, 40).expect("generated"), 11, beta);
            let pairing = Pairing::read(&ours, &theirs, &moments(&ours), &moments(&theirs));
            let most = every_start_to_the_end(&pairing, &ours, &theirs).iter().map(Start::pairs).max();
            let search = pairing.search(&ours, &theirs);
            assert_eq!(search.starts.len(), 16, "at beta {beta}");
            let kept = search.starts[search.best].pairs();
            assert_eq!(
                Some(kept),
                most,
                "at beta {beta} the search ended with {kept} pairs after {} passes",
                search.starts.iter().map(|s| s.passes).sum::<usize>()
            );
        }
    }

    #[test]
    fn weighted_by_their_margins_the_passages_of_one_article_line_up_the_start_the_search_keeps() {
        // Under a map that is not yet right, most of the pairs a pass finds
        // are each other's nearest by accident. They were found under the
        // last map, so a fit that weighs every pair alike carries them into
        // the next one, and they hold it where it was. A pair of passages of
        // one article stands further above the vectors each of its two lies
        // nearest, and weighted by that margin the passages carry the fit.
        // On these two corpora the unweighted fit kept a start whose pairs
        // were passages of one article only in part: 70 of its 98, and 92
        // of its 169.
        for (seed, beta) in [(6, 0.0), (12, 1.0)] {
            let (c, owner) = articles_dealt(1000, 32, 8, 10, seed, 40).expect("generated");
            let (ours, theirs) = tenants(&c, 11, beta);
            let pairing = Pairing::read(&ours, &theirs, &moments(&ours), &moments(&theirs));
            let search = pairing.search(&ours, &theirs);
            let kept = &search.starts[search.best];
            let half = c.base.len() / 2;
            let same = kept.last.iter().filter(|&&(o, t)| owner[o] == owner[half + t]).count();
            assert!(
                kept.pairs() >= 150 && same * 20 >= kept.pairs() * 19,
                "seed {seed} at beta {beta}: the search kept a start of {} whose {} pairs hold {same} of \
                 passages of one article",
                search.starts.len(),
                kept.pairs()
            );
        }
    }

    #[test]
    fn a_pairs_margin_is_how_far_it_stands_above_the_tenth_best_score_of_either_of_its_vectors() {
        // Against every score worked out apart from the blocks and threads
        // that find them: with the other set larger than a block of every
        // thread's share on a machine of up to 32 threads, then holding
        // fewer vectors than the tenth, where the last of them is the bar.
        let ours = lowrank(70, 6, 3, 1, 1).normalised().expect("normalised");
        for m in [600, 7] {
            let theirs = lowrank(m, 6, 3, 1, 2).normalised().expect("normalised");
            let score = |o: usize, t: usize| quick_dot(ours.row(o), theirs.row(t));
            let ranked = |mut s: Vec<f64>| {
                s.sort_by(|a, b| b.total_cmp(a));
                s[(MARGIN_RANK - 1).min(s.len() - 1)]
            };
            let best_of = |s: &[f64]| (0..s.len()).fold(0, |b, i| if s[i] > s[b] { i } else { b });
            let mut want = (Vec::new(), Vec::new());
            for t in 0..m {
                let column: Vec<f64> = (0..ours.len()).map(|o| score(o, t)).collect();
                let o = best_of(&column);
                let row: Vec<f64> = (0..m).map(|u| score(o, u)).collect();
                if best_of(&row) == t {
                    want.0.push((o, t));
                    want.1.push(score(o, t) - ranked(column).max(ranked(row)));
                }
            }
            let Paired { pairs, margins } = mutual_nearest(&ours, &theirs);
            assert_eq!(pairs, want.0, "{m} of theirs");
            assert!(!pairs.is_empty() && margins.iter().all(|&g| g >= 0.0), "{m} of theirs: {margins:?}");
            for ((got, want), pair) in margins.iter().zip(&want.1).zip(&pairs) {
                assert_eq!(got, want, "{m} of theirs, pair {pair:?}");
            }
        }
    }

    #[test]
    fn a_row_says_how_many_starts_each_refinement_searched() {
        // A row's figure from a search of one start is what that start, run
        // to the end, finds; from more, the cuts may have dropped the start
        // that would have ended with the most pairs. So the row counts each
        // refinement's starts, as its search made them. The stand-in's
        // signs cannot be read and both refinements search 16. In the other
        // corpus every component but the first is skewed, each by a scale of
        // its own, so each of the largest axes has a sign to read and each
        // refinement searches one. The first is a constant that holds most
        // of every vector's length, so that taking a vector to unit length
        // scales it nearly evenly and keeps the skew (in a numpy trial of
        // the pairing's reading on 30 seeds of this shape, every sign stood
        // at least 7.5 standard errors clear, where it needs 3).
        let skewed = |rows: usize, salt: u64| {
            let mut s = Stream(splitmix(salt));
            let data = (0..rows * 13)
                .map(|i| match i % 13 {
                    0 => 30.0,
                    j => (-(1.0 - s.unit()).ln() - 1.0) * 0.7f64.powi(j as i32 - 1),
                })
                .collect();
            Vectors { dim: 13, data }.normalised().expect("no row is zero")
        };
        let lone = Corpus {
            base: skewed(600, 1),
            queries: skewed(20, 2),
            label: "skewed".to_string(),
        };
        let unread = Corpus::stand_in(600, 16, 4, 3, 20).expect("generated");
        for (corpus, starts) in [(&unread, 16), (&lone, 1)] {
            let sweep = Sweep {
                k: 10,
                betas: vec![0.0],
                known_pairs: vec![4],
                key_seed: 11,
                forms: vec![KeyForm::Rotation],
            };
            let report = run(corpus, &sweep).expect("the sweep runs");
            let row = &report.rows(KeyForm::Rotation).expect("measured")[0];
            assert_eq!(
                (row.starts, row.by_reference.starts),
                (starts, starts),
                "{}: the refinements searched {} and {} starts",
                corpus.label,
                row.starts,
                row.by_reference.starts
            );
        }
    }

    #[test]
    fn the_control_passes_only_where_the_refined_eigenvector_observer_recovered_the_permutation() {
        // The pairing alone finds nothing in any row here: the control reads
        // the refined map, the eigenvector observer's figure.
        let row = |beta: f64, own: f64, found: f64| BetaRow {
            beta,
            recalls: Recalls {
                cosine_ann: own,
                cosine_exact: own,
                euclidean_exact: own,
                index: 1.0,
            },
            other_key: 0.0,
            by_components: Observed {
                recall: own,
                components: 1.0,
                carried: 1.0,
            },
            by_eigenvectors: Observed {
                recall: 0.0,
                components: 0.0,
                carried: 0.0,
            },
            by_neighbours: Observed {
                recall: found,
                components: 0.0,
                carried: 0.0,
            },
            starts: 1,
            by_reference: Decrypted {
                paired: 0.0,
                refined: 0.0,
                starts: 1,
            },
            recovered: Vec::new(),
        };
        let report = |keys: Vec<KeyRows>| Report {
            corpus: "t".to_string(),
            n: 100,
            dim: 4,
            queries: 1,
            k: 10,
            chance: 0.1,
            unrelated: 0.1,
            plaintext: row(0.0, 1.0, 1.0).recalls,
            keys,
            failures: Vec::new(),
        };
        let both = report(vec![
            KeyRows {
                form: KeyForm::Permutation,
                rows: vec![row(0.0, 1.0, 0.85), row(1.0, 0.9, 0.5), row(2.0, 0.7, 0.7)],
            },
            KeyRows {
                form: KeyForm::Rotation,
                rows: vec![row(0.0, 1.0, 0.1), row(1.0, 0.9, 0.1)],
            },
        ]);
        let control = both.control();
        let verdicts: Vec<(f64, bool)> = control.iter().map(|c| (c.beta, c.passed)).collect();
        // Beta 2 had no rotation to read against.
        assert_eq!(verdicts, [(0.0, true), (1.0, false)], "{control:?}");
        assert_eq!((control[1].found, control[1].own), (0.5, 0.9));
        assert_eq!(both.bounded_betas(), [0.0]);
        let alone = report(vec![KeyRows {
            form: KeyForm::Rotation,
            rows: vec![row(0.0, 1.0, 0.1)],
        }]);
        assert!(alone.control().is_empty(), "a control with no permutation to recover");
    }

    #[test]
    fn a_rotation_the_observer_recovered_where_it_missed_the_permutation_is_reported_as_a_leak() {
        // A recovery of the rotation is a leak whether the control passed or
        // not, so the control carries the rotation's figure and says whether
        // it reaches the same bar. The figures are what an earlier build,
        // whose two forms of key drew their noise apart, measured on BGE-M3
        // over Wikipedia at beta 2: 0.141 of the permutation's misrouted
        // neighbours and 0.743 of the rotation's, where each key's own
        // queries found 0.82.
        let observed = |recall: f64| Observed {
            recall,
            components: 0.0,
            carried: 0.0,
        };
        let row = |own: f64, found: f64| BetaRow {
            beta: 2.0,
            recalls: Recalls {
                cosine_ann: own,
                cosine_exact: own,
                euclidean_exact: own,
                index: 1.0,
            },
            other_key: 0.0,
            by_components: observed(0.0),
            by_eigenvectors: observed(0.0),
            by_neighbours: observed(found),
            starts: 1,
            by_reference: Decrypted {
                paired: 0.0,
                refined: 0.0,
                starts: 1,
            },
            recovered: Vec::new(),
        };
        let control_of = |rotated: f64| {
            let report = Report {
                corpus: "t".to_string(),
                n: 100,
                dim: 4,
                queries: 1,
                k: 10,
                chance: 0.1,
                unrelated: 0.1,
                plaintext: row(1.0, 1.0).recalls,
                keys: vec![
                    KeyRows {
                        form: KeyForm::Permutation,
                        rows: vec![row(0.821, 0.141)],
                    },
                    KeyRows {
                        form: KeyForm::Rotation,
                        rows: vec![row(0.820, rotated)],
                    },
                ],
                failures: Vec::new(),
            };
            let Value::Map(doc) = report.to_value() else {
                panic!("the document is not an object");
            };
            let Some(Value::List(control)) = doc.get("control") else {
                panic!("the document has no control: {doc:?}");
            };
            assert_eq!(control.len(), 1, "{control:?}");
            let Value::Map(c) = &control[0] else {
                panic!("a control entry is {:?}", control[0]);
            };
            c.clone()
        };
        let leaked = control_of(0.743);
        assert_eq!(leaked.get("passed"), Some(&Value::Bool(false)), "{leaked:?}");
        assert_eq!(
            leaked.get("rotated"),
            Some(&Value::Float(0.743)),
            "the control at beta 2 does not carry what the observer found under the rotation: {leaked:?}"
        );
        assert_eq!(leaked.get("rotated_own"), Some(&Value::Float(0.820)), "{leaked:?}");
        assert_eq!(
            leaked.get("rotation_recovered"),
            Some(&Value::Bool(true)),
            "0.743 of 0.820 under the rotation is not reported as recovered: {leaked:?}"
        );
        let held = control_of(0.1);
        assert_eq!(held.get("rotation_recovered"), Some(&Value::Bool(false)), "{held:?}");
    }

    #[test]
    fn the_two_forms_of_one_seed_encrypt_to_orthogonal_images_of_each_other() {
        // The permutation is the rotation's control, so the two must differ
        // by their key alone: the rotated ciphertexts are the permuted ones
        // taken through `R Pᵀ`, noise and all, at every β.
        let v = lowrank(50, 16, 4, 3, 3).normalised().expect("normalised");
        let (p, r) = (Key::derive(1, 16, KeyForm::Permutation), Key::derive(1, 16, KeyForm::Rotation));
        assert_eq!(p.scale(), r.scale());
        let between = r.map_from(&p, 16);
        for beta in [0.0, 0.5, 2.0] {
            let carried = apply(&between, &p.encrypt_all(&v, beta, 0));
            let rotated = r.encrypt_all(&v, beta, 0);
            for i in 0..v.len() {
                let gap = carried.row(i).iter().zip(rotated.row(i)).map(|(a, b)| (a - b).abs()).fold(0.0, f64::max);
                assert!(
                    gap < 1e-9,
                    "at beta {beta} row {i} under the rotation lies {gap} from the permuted row carried by R Pᵀ"
                );
                // One vector encrypted alone is the same as in a sweep.
                assert_eq!(r.encrypt(v.row(i), beta, i as u64), rotated.row(i), "row {i} at beta {beta}");
            }
        }
    }

    /// A report of one β under a permutation and a rotation, each row's own
    /// key finding `own`, the misrouted queries `other` before any observer
    /// and `found` after its refined map; `n` vectors, `k` 10, and an
    /// unrelated query finding `unrelated`.
    fn controlled(n: usize, unrelated: f64, rows: [(f64, f64, f64); 2]) -> Report {
        let observed = |recall: f64| Observed {
            recall,
            components: 0.0,
            carried: 0.0,
        };
        let row = |(own, other, found): (f64, f64, f64)| BetaRow {
            beta: 2.0,
            recalls: Recalls {
                cosine_ann: own,
                cosine_exact: own,
                euclidean_exact: own,
                index: 1.0,
            },
            other_key: other,
            by_components: observed(0.0),
            by_eigenvectors: observed(0.0),
            by_neighbours: observed(found),
            starts: 1,
            by_reference: Decrypted {
                paired: 0.0,
                refined: 0.0,
                starts: 1,
            },
            recovered: Vec::new(),
        };
        Report {
            corpus: "t".to_string(),
            n,
            dim: 4,
            queries: 50,
            k: 10,
            chance: 10.0 / n as f64,
            unrelated,
            plaintext: row((1.0, 0.0, 0.0)).recalls,
            keys: vec![
                KeyRows {
                    form: KeyForm::Permutation,
                    rows: vec![row(rows[0])],
                },
                KeyRows {
                    form: KeyForm::Rotation,
                    rows: vec![row(rows[1])],
                },
            ],
            failures: Vec::new(),
        }
    }

    #[test]
    fn a_control_whose_own_key_finds_about_chance_recovers_nothing() {
        // Where the key's own queries find about what an answer drawn at
        // random finds, there are no neighbours to recover, and an observer
        // finding as much, or a little more by luck, recovered nothing
        // (encrecall on lowrank:2000:16:3:4 at beta 4096, chance 0.005: the
        // refined map found 0.0080 where the own key found 0.0020).
        for (own, found) in [(0.002, 0.002), (0.0, 0.0), (0.002, 0.012), (0.004, 0.006)] {
            let report = controlled(2000, 0.004, [(own, 0.003, found), (own, 0.003, found)]);
            let control = report.control();
            assert_eq!(control.len(), 1, "{control:?}");
            let c = control[0];
            assert!(!c.passed, "own {own}, found {found}: the control passed: {c:?}");
            assert!(!c.rotation_recovered, "own {own}, found {found}: the rotation was recovered: {c:?}");
            assert!(report.bounded_betas().is_empty(), "{:?}", report.bounded_betas());
        }
        // What the misrouted queries find before any observer is not the
        // observer's: 0.42 where the own key finds 0.5 and the misroute 0.3
        // is 0.12 of the 0.2 it could add.
        let report = controlled(2000, 0.004, [(0.5, 0.3, 0.42), (0.5, 0.3, 0.42)]);
        let c = report.control()[0];
        assert!(!c.passed && !c.rotation_recovered, "{c:?}");
    }

    #[test]
    fn each_control_line_says_what_its_figures_show() {
        // The figures an earlier build, whose two forms of key drew their
        // noise apart, measured on BGE-M3 over Wikipedia, 20,000 vectors
        // (chance 0.0005, an unrelated query 0): (own key, misroute, refined
        // map) under the permutation, then under the rotation.
        let line = |report: &Report| {
            let lines = report.control_lines();
            assert!(!lines.is_empty(), "no control lines: {report:?}");
            lines
        };
        let says = |lines: &[String], want: &str, never: &[&str]| {
            assert!(lines[0].contains(want), "the line does not say `{want}`: {lines:?}");
            for not in never {
                assert!(!lines[0].contains(not), "the line says `{not}`: {lines:?}");
            }
        };
        let counts = "it recovered the permutation, so its figure against the rotation counts";
        let leaks = "it did not recover the permutation, but it recovered the rotation, so that much leaks";
        let nothing = "shows nothing about a stronger observer";
        let nothing_to_recover = "too few of their neighbours";
        // Beta 2: the permutation missed, the rotation recovered.
        let leaked = line(&controlled(20000, 0.0, [(0.821, 0.001, 0.141), (0.820, 0.0005, 0.743)]));
        says(&leaked, leaks, &[counts, nothing, nothing_to_recover]);
        assert!(leaked[0].contains("under the rotation it found 0.7430"), "{leaked:?}");
        // Beta 1: both recovered.
        let passed = line(&controlled(20000, 0.0, [(0.918, 0.001, 0.817), (0.9175, 0.0, 0.816)]));
        says(&passed, counts, &[leaks, nothing, nothing_to_recover]);
        assert_eq!(passed.len(), 1, "a closing line where the control passed: {passed:?}");
        // Beta 4: neither recovered.
        let missed = line(&controlled(20000, 0.0, [(0.575, 0.0, 0.0205), (0.587, 0.0005, 0.1005)]));
        says(&missed, nothing, &[counts, leaks, nothing_to_recover]);
        assert!(missed[1].contains("recovered the permutation at no beta"), "{missed:?}");
        // Own keys at about chance: nothing to recover.
        let empty = line(&controlled(2000, 0.004, [(0.002, 0.003, 0.012), (0.002, 0.003, 0.012)]));
        says(&empty, nothing_to_recover, &[counts, leaks, nothing]);
        assert!(empty[0].contains("shows nothing either way"), "{empty:?}");
        assert!(empty[1].contains("had no neighbours to recover"), "{empty:?}");
    }

    #[test]
    fn the_verdict_says_cosine_degrades_only_past_its_tolerance() {
        let recalls = |cosine: f64, euclidean: f64| Recalls {
            cosine_ann: cosine,
            cosine_exact: cosine,
            euclidean_exact: euclidean,
            index: 1.0,
        };
        let nothing = Observed {
            recall: 0.0,
            components: 0.0,
            carried: 0.0,
        };
        let report = |cosine: f64, euclidean: f64| Report {
            corpus: "t".to_string(),
            n: 100,
            dim: 4,
            queries: 1,
            k: 10,
            chance: 0.1,
            unrelated: 0.1,
            plaintext: recalls(1.0, 1.0),
            keys: vec![KeyRows {
                form: KeyForm::Permutation,
                rows: vec![BetaRow {
                    beta: 1.0,
                    recalls: recalls(cosine, euclidean),
                    other_key: 0.0,
                    by_components: nothing,
                    by_eigenvectors: nothing,
                    by_neighbours: nothing,
                    starts: 1,
                    by_reference: Decrypted {
                        paired: 0.0,
                        refined: 0.0,
                        starts: 1,
                    },
                    recovered: Vec::new(),
                }],
            }],
            failures: Vec::new(),
        };
        let past = report(0.80, 0.82);
        assert!((past.cosine_gap() - 0.02).abs() < 1e-12, "{}", past.cosine_gap());
        assert!(past.cosine_degrades());
        let within = report(0.80, 0.805);
        assert!((within.cosine_gap() - 0.005).abs() < 1e-12, "{}", within.cosine_gap());
        assert!(!within.cosine_degrades());
    }

    #[test]
    fn a_jsonl_corpus_holds_its_tail_out_as_queries_and_refuses_a_zero_vector() {
        let text = "{\"embedding\": [3, 4]}\n{\"embedding\": [0.0, 2.0]}\n{\"embedding\": [1, 0]}\n";
        let c = Corpus::from_jsonl(text.as_bytes(), 1, "t").expect("read");
        assert_eq!((c.base.len(), c.queries.len()), (2, 1));
        assert_eq!(c.base.row(0), &[0.6, 0.8]);
        let zero = "{\"embedding\": [0, 0]}\n{\"embedding\": [1, 0]}\n";
        assert!(Corpus::from_jsonl(zero.as_bytes(), 1, "t").unwrap_err().contains("no direction"));
    }
}
