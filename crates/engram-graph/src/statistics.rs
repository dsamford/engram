//! P1 — statistics sketches for the planner: what a property's VALUES look
//! like, where the cardinality model (`cardinality.rs`) knew only how many
//! nodes and relationships there are.
//!
//! Per `(label, property)`:
//!
//! * the rows (the label's members) and how many hold the property;
//! * the number of DISTINCT values, by HyperLogLog over every held value
//!   (4,096 registers, about 1.6% standard error);
//! * the MOST COMMON values and the share of rows each holds, from a sample;
//! * an EQUI-DEPTH HISTOGRAM over the rest of the sample (numbers or
//!   strings, whichever the property mostly holds), for range predicates.
//!
//! # Decoupled from the commit epoch
//!
//! A sketch is built by one column scan and then REUSED while the data
//! drifts: it is rebuilt only when the property's writes and the label's
//! membership changes since the build pass a fifth of its rows (at least
//! 64). A commit does not invalidate it. That is the design's
//! "decoupled from the commit epoch" — and why the distinct count is not
//! maintained in place: a HyperLogLog cannot subtract a deleted value, so a
//! maintained one only ever grows; a rebuild on staleness keeps it honest.
//!
//! # What reads it
//!
//! [`Graph::estimate_path_rows`] prices a node pattern's inline property
//! map (`(n:L {k: v})`) by these selectivities when
//! [`Graph::set_planner_statistics`] is on, where it otherwise assumes a
//! point lookup — so `{status: 'open'}` over half a label and `{id: 7}` no
//! longer look alike to the path orderer. A `Graph` has it off until it is
//! set; the server and the library turn it on by default
//! (`ServerConfig::planner_statistics`, `--no-planner-statistics` turning it
//! off), since it was neutral on the SF3 read families. An estimate never
//! changes an answer, only the order work is done in.
//!
//! `engram.stats.property(label, property)` reports a sketch.

use std::cmp::Ordering;
use std::collections::BTreeMap;
use std::sync::Arc;
use std::sync::atomic::Ordering as AtomicOrdering;

use engram_cypher::Value;
use engram_cypher::ast::Expr;
use engram_observe::counted;

use crate::derived::ChangeLog;
use crate::{Graph, GraphError, LABEL_LOG_CAP};

/// Register-index bits: 2^12 registers, a 1.04/√4096 ≈ 1.6% standard error.
const HLL_BITS: u32 = 12;
const HLL_REGISTERS: usize = 1 << HLL_BITS;
/// Values sampled for the most-common list and the histogram.
pub(crate) const STATS_SAMPLE: usize = 4_096;
/// Values a sketch's sample holds at most while its column is read (16,384):
/// past it, every other one is let go of and the stride doubles
/// ([`StrideSample`]).
const SAMPLE_HELD_MAX: usize = 4 * STATS_SAMPLE;
/// Most-common values kept.
const MCV_MAX: usize = 8;
/// Histogram buckets (bounds are one more).
const HISTOGRAM_BUCKETS: usize = 32;
/// A sketch is stale past this share of its rows changed...
const STALE_FRACTION: f64 = 0.2;
/// ...and at least this many.
const STALE_MIN: u64 = 64;
/// Sketches kept; past it the cache is cleared.
const STATS_CACHE_MAX: usize = 256;

/// `(label token, property token)`.
pub(crate) type StatsKey = (u32, u32);
/// The published sketches.
pub(crate) type StatsCache = BTreeMap<StatsKey, Arc<PropertyStats>>;

/// A HyperLogLog distinct-count sketch.
#[derive(Clone)]
pub struct Hll {
    registers: Vec<u8>,
}

impl Default for Hll {
    fn default() -> Self {
        Hll {
            registers: vec![0; HLL_REGISTERS],
        }
    }
}

impl Hll {
    /// Count `bytes` (a value's encoding) as seen.
    pub fn add(&mut self, bytes: &[u8]) {
        let h = hash64(bytes);
        let idx = (h >> (64 - HLL_BITS)) as usize;
        // The rank of the first set bit of the rest, with a sentinel bit so
        // it is at most 64 - HLL_BITS + 1.
        let rest = (h << HLL_BITS) | (1u64 << (HLL_BITS - 1));
        let rho = rest.leading_zeros() as u8 + 1;
        if self.registers[idx] < rho {
            self.registers[idx] = rho;
        }
    }

    /// The distinct count: Flajolet et al.'s estimator, with linear counting
    /// below 2.5 × the registers, where it is the better of the two. A 64-bit
    /// hash needs no large-range correction.
    #[must_use]
    pub fn estimate(&self) -> f64 {
        let m = HLL_REGISTERS as f64;
        let alpha = 0.7213 / (1.0 + 1.079 / m);
        let (mut sum, mut zeros) = (0.0f64, 0usize);
        for r in &self.registers {
            sum += 2f64.powi(-i32::from(*r));
            if *r == 0 {
                zeros += 1;
            }
        }
        let raw = alpha * m * m / sum;
        if raw <= 2.5 * m && zeros > 0 {
            m * (m / zeros as f64).ln()
        } else {
            raw
        }
    }
}

/// FNV-1a, then SplitMix64's finaliser: FNV alone mixes its high bits
/// poorly, and the register index is read from them.
fn hash64(bytes: &[u8]) -> u64 {
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    for b in bytes {
        h ^= u64::from(*b);
        h = h.wrapping_mul(0x0000_0100_0000_01B3);
    }
    h = (h ^ (h >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
    h = (h ^ (h >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
    h ^ (h >> 31)
}

/// The orderable kinds a histogram is built over.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Kind {
    Number,
    String,
}

fn kind_of(v: &Value) -> Option<Kind> {
    match v {
        Value::Int(_) | Value::Float(_) => Some(Kind::Number),
        Value::Str(_) => Some(Kind::String),
        _ => None,
    }
}

fn number(v: &Value) -> Option<f64> {
    match v {
        Value::Int(i) => Some(*i as f64),
        Value::Float(f) => Some(*f),
        _ => None,
    }
}

/// Two values of one kind in order: numbers by value, strings by code
/// point. `None` across kinds.
fn order(a: &Value, b: &Value) -> Option<Ordering> {
    match (a, b) {
        (Value::Str(x), Value::Str(y)) => Some(x.cmp(y)),
        _ => Some(number(a)?.total_cmp(&number(b)?)),
    }
}

/// Cypher equality, as far as a sketch needs it: `1 = 1.0`.
fn same(a: &Value, b: &Value) -> bool {
    match (number(a), number(b)) {
        (Some(x), Some(y)) => x == y,
        _ => a == b,
    }
}

/// What one `(label, property)` holds, as last sketched.
#[derive(Debug, Clone, PartialEq)]
pub struct PropertyStats {
    /// The label's members when it was built.
    pub rows: u64,
    /// The members holding the property.
    pub non_null: u64,
    /// Distinct values among them, by HyperLogLog: within a few percent,
    /// never more than `non_null`.
    pub distinct: f64,
    /// The most common values and the share of ROWS each holds, from the
    /// sample, most common first. A value is listed only when it is more
    /// common than the average sampled value.
    pub most_common: Vec<(Value, f64)>,
    /// Equi-depth bucket bounds, ascending, over the sampled values of the
    /// property's main orderable kind (numbers or strings) that are not most
    /// common. Empty when there are too few.
    pub histogram: Vec<Value>,
    /// The share of rows the histogram stands for.
    pub histogram_fraction: f64,
    /// How many held values carry each encoding tag (FC-10's
    /// `TagHistogram`, one vocabulary with the encoder): a column that is
    /// meant to hold one type and holds two shows it here.
    pub types: engram_key::value::TagHistogram,
    /// The commit stamp it was built at.
    pub built_at: u64,
}

impl PropertyStats {
    /// The share of rows without the property.
    #[must_use]
    pub fn null_fraction(&self) -> f64 {
        if self.rows == 0 {
            return 0.0;
        }
        1.0 - self.non_null as f64 / self.rows as f64
    }

    fn held_fraction(&self) -> f64 {
        if self.rows == 0 {
            0.0
        } else {
            self.non_null as f64 / self.rows as f64
        }
    }

    /// The share of rows where the property equals `v`: its own share when
    /// it is most common, else the rest shared evenly among the other
    /// distinct values.
    #[must_use]
    pub fn equality(&self, v: &Value) -> f64 {
        if self.rows == 0 || matches!(v, Value::Null) {
            return 0.0;
        }
        if let Some((_, f)) = self.most_common.iter().find(|(m, _)| same(m, v)) {
            return *f;
        }
        let common: f64 = self.most_common.iter().map(|(_, f)| f).sum();
        let rest = (self.held_fraction() - common).max(0.0);
        let others = (self.distinct - self.most_common.len() as f64).max(1.0);
        rest / others
    }

    /// The share of rows equal to a value not known at planning time (a
    /// parameter): the average over the distinct values.
    #[must_use]
    pub fn equality_unknown(&self) -> f64 {
        if self.distinct < 1.0 {
            return 0.0;
        }
        self.held_fraction() / self.distinct
    }

    /// The share of rows with the property in the range from `lo` to `hi`
    /// (either open), counted from the most common values in it and the
    /// histogram's mass between the two. `None` when the bounds are not of
    /// the histogram's kind, or there is no histogram and no most-common
    /// value of that kind.
    #[must_use]
    pub fn range(&self, lo: Option<&Value>, hi: Option<&Value>) -> Option<f64> {
        let kind = lo.or(hi).and_then(kind_of)?;
        if lo.is_some_and(|v| kind_of(v) != Some(kind)) || hi.is_some_and(|v| kind_of(v) != Some(kind)) {
            return None;
        }
        let inside = |v: &Value| {
            lo.is_none_or(|l| order(v, l).is_some_and(|o| o != Ordering::Less))
                && hi.is_none_or(|h| order(v, h).is_some_and(|o| o != Ordering::Greater))
        };
        let mut known = false;
        let mut share = 0.0;
        for (v, f) in &self.most_common {
            if kind_of(v) == Some(kind) {
                known = true;
                if inside(v) {
                    share += f;
                }
            }
        }
        if self.histogram.len() >= 2 && kind_of(&self.histogram[0]) == Some(kind) {
            known = true;
            let at = |v: Option<&Value>, open: f64| v.map_or(open, |v| self.position(v));
            let mass = (at(hi, 1.0) - at(lo, 0.0)).max(0.0);
            share += mass * self.histogram_fraction;
        }
        known.then_some(share.min(1.0))
    }

    /// The share of the histogram's mass below `v`: whole buckets below it,
    /// plus the part of its own bucket (linear for numbers, half for
    /// strings).
    fn position(&self, v: &Value) -> f64 {
        let b = &self.histogram;
        let buckets = (b.len() - 1) as f64;
        if order(v, &b[0]).is_some_and(|o| o != Ordering::Greater) {
            return 0.0;
        }
        if order(v, &b[b.len() - 1]).is_some_and(|o| o != Ordering::Less) {
            return 1.0;
        }
        // The bucket [b[i], b[i+1]) holding v.
        let i = b.partition_point(|x| order(x, v).is_some_and(|o| o != Ordering::Greater)) - 1;
        let within = match (number(v), number(&b[i]), number(&b[i + 1])) {
            (Some(x), Some(l), Some(h)) if h > l => ((x - l) / (h - l)).clamp(0.0, 1.0),
            _ => 0.5,
        };
        (i as f64 + within) / buckets
    }
}

/// What a test runs between a sketch's build and its keeping — where an
/// ENCRYPT lands in production.
#[cfg(any(test, feature = "race-hooks-for-test"))]
pub type StatsBuiltHook = RaceHook;

/// A test's step, run once where a race lands (none in a build that serves).
type RaceHook = Box<dyn FnOnce(&Graph)>;

#[cfg(any(test, feature = "race-hooks-for-test"))]
std::thread_local! {
    static STATS_BUILT_HOOK: std::cell::RefCell<Option<StatsBuiltHook>> = const { std::cell::RefCell::new(None) };
}

/// Run `hook` once, on this thread, between the next sketch's build and its
/// keeping. Only in a build with the `race-hooks-for-test` feature — this
/// crate's tests and the simulation: a build that serves has no hook to set
/// (the review of #29).
#[doc(hidden)]
#[cfg(any(test, feature = "race-hooks-for-test"))]
pub fn set_stats_built_hook_for_test(hook: Option<StatsBuiltHook>) {
    STATS_BUILT_HOOK.with(|h| *h.borrow_mut() = hook);
}

/// The hook a test set, once.
#[cfg(any(test, feature = "race-hooks-for-test"))]
fn take_stats_built_hook() -> Option<RaceHook> {
    STATS_BUILT_HOOK.with(|h| h.borrow_mut().take())
}

/// None: a build that serves has no hook.
#[cfg(not(any(test, feature = "race-hooks-for-test")))]
fn take_stats_built_hook() -> Option<RaceHook> {
    None
}

/// Ids of a label's span a member past which its statistics gather its
/// members' values one by one rather than read the property's column over
/// the span: a span of four times the members reads no more than the
/// columnar aggregates' scan reads before it declines to its gather.
const SPAN_IDS_A_MEMBER: u64 = 4;

/// Members a gather of a scattered label's values reads between two looks at
/// its statement's stop.
const GATHER_PART: usize = 1_024;

impl Graph {
    /// Turn the planner's use of property statistics on or off (default
    /// off): a node pattern's inline property map is then priced by the
    /// sketch's selectivities rather than as a point lookup.
    pub fn set_planner_statistics(&self, on: bool) {
        self.planner_statistics.set(on);
    }

    /// The sketch of `label`.`prop`: the published one while it is fresh,
    /// else built now. `None` when nothing ever carried the label or the
    /// property.
    pub fn property_stats(&self, label: &str, prop: &str) -> Result<Option<Arc<PropertyStats>>, GraphError> {
        let (Some(lt), Some(pt)) = (
            self.token_peek("lbl:", &self.labels, label),
            self.token_peek("prop:", &self.props, prop),
        ) else {
            return Ok(None);
        };
        if let Some(s) = self.stats_cache.load().get(&(lt, pt)) {
            // A sketch holding values of a property encrypted since is never
            // served, however fresh; it is built again (the review of #28).
            let holds_values = !s.most_common.is_empty() || !s.histogram.is_empty();
            if holds_values && self.is_encrypted_token(pt) {
                counted!("graph.property statistics holding values of an encrypted property not served");
            } else if !self.stats_stale(s, label, lt, pt) {
                counted!("graph.property statistics still fresh");
                return Ok(Some(Arc::clone(s)));
            } else {
                counted!("graph.property statistics stale");
            }
        }
        // Read before the build makes the logs it is judged stale by: an
        // ENCRYPT or a shred that removes one after it moves this.
        let forgotten = self.prop_logs_forgotten.load(AtomicOrdering::SeqCst);
        let built = Arc::new(self.build_property_stats(label, lt, pt)?);
        if let Some(hook) = take_stats_built_hook() {
            hook(self);
        }
        // Encrypted while it was built: its sample was read under the
        // catalogue before, and kept it would hand a later DECRYPT holder
        // plaintext with no read on the record (the review of #28). This
        // statement keeps its answer; the cache does not.
        if (!built.most_common.is_empty() || !built.histogram.is_empty()) && self.is_encrypted_token(pt) {
            counted!("graph.property statistics not kept: the property was encrypted while they were built");
            return Ok(Some(built));
        }
        // Built across a read the statement's key view refused (remediation
        // plan NEW-1), the sketch is missing the rows that read was not
        // shown: this statement fails at its end, and the sketch is not kept
        // for the statements after it, which would price and answer from it.
        if crate::statement_view::view_refusal().is_some() {
            counted!("graph.property statistics not kept: a read under its view was refused");
            return Ok(Some(built));
        }
        // Built across the removal of a log it made — an ENCRYPT of the
        // property, even with no value sampled, or a shred: kept, it would
        // have no log to be judged stale by, and every later write to the
        // property would go uncounted (the release-candidate sync's review).
        // Asked inside the swap, so the question and the insert are one step
        // against the drop of the sketches that follows the removal: either
        // this insert lands first and that drop takes it, or the drop landed
        // first, the swap is retried, and the question sees the removal.
        let mut kept = false;
        self.stats_cache.rcu(|cur| {
            kept = self.prop_logs_forgotten.load(AtomicOrdering::SeqCst) == forgotten;
            if !kept {
                return Arc::clone(cur);
            }
            let mut next = if cur.len() >= STATS_CACHE_MAX {
                StatsCache::new()
            } else {
                (**cur).clone()
            };
            next.insert((lt, pt), Arc::clone(&built));
            Arc::new(next)
        });
        if !kept {
            counted!("graph.property statistics not kept: a property log was removed while they were built");
        }
        Ok(Some(built))
    }

    /// Whether the label and property have changed by more than a fifth of
    /// the sketch's rows since it was built. The logs are counted only when
    /// their epochs moved, and never past the limit.
    fn stats_stale(&self, s: &PropertyStats, label: &str, lt: u32, pt: u32) -> bool {
        let limit = ((s.rows as f64 * STALE_FRACTION) as u64).max(STALE_MIN);
        if self.count_label_nodes(label).abs_diff(s.rows) > limit {
            return true;
        }
        let mut changed = 0u64;
        if self.prop_epoch(pt) > s.built_at {
            let logs = self.prop_log.borrow();
            match logs.get(&pt) {
                Some(log) if log.covers(s.built_at) => {
                    changed += log.since(s.built_at).take(limit as usize + 1).count() as u64;
                }
                _ => return true,
            }
        }
        if self.label_epoch(lt) > s.built_at {
            let logs = self.label_log.borrow();
            match logs.get(&lt) {
                Some(log) if log.covers(s.built_at) => {
                    changed += log.since(s.built_at).take(limit as usize + 1).count() as u64;
                }
                _ => return true,
            }
        }
        changed > limit
    }

    /// One column scan over the label's committed members — or, for a label
    /// scattered across the partition, a gather of its members' values —
    /// every held value into the distinct-count sketch, a stride sample (in
    /// id order) into the most-common list and the histogram.
    ///
    /// The column is read as it streams, and the sample kept as it is read
    /// ([`StrideSample`]), the statement's stop read every window and every
    /// 1,024 rows and what the read and the sample hold charged to its meter
    /// (ledger L-2099): the read gathered every node's value of the property
    /// before the sample was taken from them, and the store held every node
    /// record of the partition to serve it, with no stop.
    fn build_property_stats(&self, label: &str, lt: u32, pt: u32) -> Result<PropertyStats, GraphError> {
        // The logs staleness is judged from, before the scan.
        self.prop_log
            .borrow_mut()
            .entry(pt)
            .or_insert_with(|| self.new_prop_log());
        self.label_log
            .borrow_mut()
            .entry(lt)
            .or_insert_with(|| ChangeLog::new(LABEL_LOG_CAP));
        let at = self.store.now_ts();
        // No catch-up takes entries into a sketch: the logs above this stamp
        // are only COUNTED, against a fifth of the rows, to say it is stale
        // (`stats_stale`), so nothing is added to its totals twice. A change
        // the sketch holds already may be among those counted, and has it
        // built again that much sooner.
        let held_at = self.held_before_the_members(at);
        let members = self.members_committed(Some(label))?;
        let rows = members.len() as u64;
        let mut hll = Hll::default();
        let mut types = engram_key::value::TagHistogram::new();
        let mut held = StrideSample::default();
        let sample_bytes = std::cell::Cell::new(0u64);
        let mut stop = crate::build_budget::ScanStop::statement();
        // The label's id span alone (ledger L-2087): read over the whole node
        // partition, a small label's statistics of a property every node
        // carries (`id`, `name`, `status`) read millions of rows to sketch a
        // few, and kept only the label's members.
        let first = members.iter().next();
        let last = members.iter().last();
        let span_lo = first.map_or([0u8; 8], u64::to_be_bytes);
        let span_hi = last.and_then(|l| l.checked_add(1)).map(u64::to_be_bytes);
        let mut read_rows = 0u64;
        let mut offer = |tagged: &[u8]| {
            hll.add(tagged);
            if let Some(b) = tagged.first() {
                types.record(engram_key::value::Tag::from_byte(*b));
            }
            held.offer(tagged);
            sample_bytes.set(held.bytes);
        };
        // A label whose members are spread across the id space — one given
        // to nodes as a live graph made them — has a span of nearly the
        // partition, and the span's read read nearly every node's value to
        // sketch a few (the review of L-2087). Past four ids of its span a
        // member, the members' values are gathered one by one, in id order,
        // as the columnar aggregates gather past their span's budget: the
        // sample is the stride sample of the same values. The gather reads
        // each member's newest value, as a statement's per-member read does,
        // where the span's read reads at `at`: a value written since the
        // sketch began may be in its sample, as it would be in a sketch built
        // a moment later.
        let span = match (first, last) {
            (Some(f), Some(l)) => l.saturating_sub(f).saturating_add(1),
            _ => 0,
        };
        let gather = span > (members.len() as u64).saturating_mul(SPAN_IDS_A_MEMBER);
        let complete = if first.is_none() {
            true
        } else if gather {
            counted!("graph.property statistics gathered a scattered label's values by member");
            // The members a part at a time, taken from the membership as
            // they are read: collected first, the ids were eight bytes a
            // member, outside the look — 80 MB for a label of ten million.
            let mut ids = members.iter();
            let mut part: Vec<[u8; 8]> = Vec::with_capacity(GATHER_PART);
            let part_bytes = (GATHER_PART * std::mem::size_of::<[u8; 8]>()) as u64;
            let mut complete = true;
            loop {
                part.clear();
                part.extend(ids.by_ref().take(GATHER_PART).map(u64::to_be_bytes));
                if part.is_empty() {
                    break;
                }
                if !stop.look(sample_bytes.get().saturating_add(part_bytes)) {
                    complete = false;
                    break;
                }
                // Projected to the one property (ledger L-2363): a record sealed in chunks opens only its own.
                self.store.get_many_projected_with(&self.nodes, part.iter(), &[pt], |_, g| {
                    read_rows += 1;
                    if let Some(tagged) = crate::gathered_property(g, pt) {
                        offer(&tagged);
                    }
                });
            }
            complete
        } else {
            self.store.scan_column_range_each(
                &self.nodes,
                &span_lo,
                span_hi.as_ref().map(<[u8; 8]>::as_slice),
                pt,
                at,
                &mut |read| stop.look(read.saturating_add(sample_bytes.get())),
                &mut |body, tagged| {
                    read_rows += 1;
                    let Ok(id) = <[u8; 8]>::try_from(body) else {
                        return;
                    };
                    if members.contains(u64::from_be_bytes(id)) {
                        offer(tagged);
                    }
                },
            )
        };
        counted!("graph.property statistics rows read", read_rows);
        if !complete {
            counted!("graph.property statistics were stopped with their statement");
            return Err(stop.stopped());
        }
        self.widen_prop_log(pt, members.len());
        let non_null = held.seen as u64;
        // An encrypted property's sketch is its counts alone: a sample would
        // be opened through this statement's column reader and kept, in a
        // cache every later statement is answered from, as plaintext — served
        // without the audit record an opened value needs (the rev 275
        // review). Its distinct count is no better than the count of values.
        let encrypted = self.is_encrypted_token(pt);
        let held = if encrypted {
            counted!("graph.property statistics of an encrypted property kept to counts");
            Vec::new()
        } else {
            held.finish()
        };
        let sample: Vec<(Vec<u8>, Value)> = held
            .into_iter()
            .filter_map(|t| {
                let v = crate::decode_prop_opt(&t)?;
                (!matches!(v, Value::Null)).then_some((t, v))
            })
            .collect();
        let n = sample.len();
        // Most common: above the average sampled frequency, and seen twice.
        let mut counts: BTreeMap<&[u8], (usize, &Value)> = BTreeMap::new();
        for (t, v) in &sample {
            counts.entry(t.as_slice()).or_insert((0, v)).0 += 1;
        }
        let held_share = if rows == 0 { 0.0 } else { non_null as f64 / rows as f64 };
        let average = if counts.is_empty() { 0.0 } else { n as f64 / counts.len() as f64 };
        let mut common: Vec<(&[u8], usize, &Value)> = counts
            .iter()
            .filter(|(_, (c, _))| *c >= 2 && *c as f64 > average)
            .map(|(t, (c, v))| (*t, *c, *v))
            .collect();
        common.sort_by(|a, b| b.1.cmp(&a.1).then(a.0.cmp(b.0)));
        common.truncate(MCV_MAX);
        let most_common: Vec<(Value, f64)> = common
            .iter()
            .map(|(_, c, v)| ((*v).clone(), *c as f64 / n as f64 * held_share))
            .collect();
        // The histogram: the rest of the sample, of its commonest kind.
        let is_common = |t: &[u8]| common.iter().any(|(c, _, _)| *c == t);
        let rest: Vec<&Value> = sample
            .iter()
            .filter(|(t, _)| !is_common(t))
            .map(|(_, v)| v)
            .collect();
        let numbers = rest.iter().filter(|v| kind_of(v) == Some(Kind::Number)).count();
        let strings = rest.iter().filter(|v| kind_of(v) == Some(Kind::String)).count();
        let kind = if numbers >= strings { Kind::Number } else { Kind::String };
        let mut of_kind: Vec<&Value> = rest.into_iter().filter(|v| kind_of(v) == Some(kind)).collect();
        of_kind.sort_by(|a, b| order(a, b).unwrap_or(Ordering::Equal));
        let (histogram, histogram_fraction) = if of_kind.len() > HISTOGRAM_BUCKETS {
            let last = of_kind.len() - 1;
            let bounds = (0..=HISTOGRAM_BUCKETS)
                .map(|i| of_kind[i * last / HISTOGRAM_BUCKETS].clone())
                .collect();
            (bounds, of_kind.len() as f64 / n as f64 * held_share)
        } else {
            (Vec::new(), 0.0)
        };
        counted!("graph.property statistics built");
        Ok(PropertyStats {
            rows,
            non_null,
            distinct: if encrypted { non_null as f64 } else { hll.estimate().min(non_null as f64) },
            most_common,
            histogram,
            histogram_fraction,
            types,
            built_at: held_at,
        })
    }

    /// The oldest sketch over `prop` or `label` — a consumer the log pruners
    /// count, so the logs a sketch's staleness is judged from are not pruned
    /// out from under it.
    pub(crate) fn stats_log_floor(&self, prop: Option<u32>, label: Option<u32>) -> Option<u64> {
        self.stats_cache
            .load()
            .iter()
            .filter(|((lt, pt), _)| prop == Some(*pt) || label == Some(*lt))
            .map(|(_, s)| s.built_at)
            .min()
    }

    /// The share of `labels`' nodes matching an inline property map `props`
    /// (a literal map; a value that is not a literal is priced as an unknown
    /// equality), by the sketches of the smallest label: the product over its
    /// keys, as if independent. `None` when the lever is off, the map is not
    /// a literal map, or no key has a sketch.
    pub(crate) fn pattern_selectivity(&self, labels: &[String], props: &Expr) -> Option<f64> {
        if !self.planner_statistics.get() {
            return None;
        }
        let Expr::Map(entries) = props else {
            return None;
        };
        let label = labels.iter().min_by_key(|l| self.count_label_nodes(l))?;
        let mut sel = None;
        for (key, e) in entries {
            let Ok(Some(s)) = self.property_stats(label, key) else {
                continue;
            };
            let f = match literal(e) {
                Some(v) => s.equality(&v),
                None => s.equality_unknown(),
            };
            sel = Some(sel.unwrap_or(1.0) * f);
        }
        sel
    }

    /// [`Graph::pattern_selectivity`] by the sketches held and fresh alone: none
    /// is built, and no column is read, to learn what a road would cost.
    pub(crate) fn selectivity_by_fresh_sketches(&self, labels: &[String], props: &Expr) -> Option<f64> {
        if !self.planner_statistics.get() {
            return None;
        }
        let Expr::Map(entries) = props else {
            return None;
        };
        let label = labels.iter().min_by_key(|l| self.committed_label_count(l))?;
        let lt = self.token_peek("lbl:", &self.labels, label)?;
        let held = self.stats_cache.load();
        let mut share = None;
        for (key, e) in entries {
            let Some(pt) = self.token_peek("prop:", &self.props, key).filter(|pt| !self.is_encrypted_token(*pt)) else {
                continue;
            };
            let Some(s) = held.get(&(lt, pt)).filter(|s| !self.stats_stale(s, label, lt, pt)) else {
                continue;
            };
            let f = match literal(e) {
                Some(v) => s.equality(&v),
                None => s.equality_unknown(),
            };
            share = Some(share.unwrap_or(1.0) * f);
        }
        share
    }
}

/// The stride sample of a column's held values, in id order, kept as the
/// column is read (ledger L-2099): every `stride`-th value from the first, the
/// stride a power of two that doubles, every other value let go of, each time
/// more than [`SAMPLE_HELD_MAX`] are held. The sketch's sample is every
/// `ceil(seen / STATS_SAMPLE)`-th held value; taken from what is kept, it is
/// that sample exactly while no more than [`SAMPLE_HELD_MAX`] values were
/// read, and past it the values at a stride of the next multiple of
/// `stride` — as many of them, within a factor of two. It gathered every
/// held value of the column first, the whole column of a property of the
/// node partition.
#[derive(Debug)]
struct StrideSample {
    /// Every `stride`-th held value read so far, from the first.
    kept: Vec<Vec<u8>>,
    /// The places between two kept values: a power of two.
    stride: usize,
    /// Held values read so far.
    seen: usize,
    /// The bytes `kept` holds.
    bytes: u64,
}

impl Default for StrideSample {
    fn default() -> Self {
        StrideSample {
            kept: Vec::new(),
            stride: 1,
            seen: 0,
            bytes: 0,
        }
    }
}

impl StrideSample {
    /// The next held value read.
    fn offer(&mut self, tagged: &[u8]) {
        if self.seen.is_multiple_of(self.stride) {
            self.bytes += tagged.len() as u64;
            self.kept.push(tagged.to_vec());
            if self.kept.len() > SAMPLE_HELD_MAX {
                let mut at = 0usize;
                self.kept.retain(|_| {
                    at += 1;
                    at % 2 == 1
                });
                self.stride *= 2;
                self.bytes = self.kept.iter().map(|v| v.len() as u64).sum();
            }
        }
        self.seen += 1;
    }

    /// The sketch's sample of what was read.
    fn finish(self) -> Vec<Vec<u8>> {
        let want = self.seen.div_ceil(STATS_SAMPLE).max(1);
        self.kept.into_iter().step_by(want.div_ceil(self.stride).max(1)).collect()
    }
}

/// A literal expression's value, for pricing.
fn literal(e: &Expr) -> Option<Value> {
    match e {
        Expr::Int(i) => Some(Value::Int(*i)),
        Expr::Float(f) => Some(Value::Float(*f)),
        Expr::Str(s) => Some(Value::Str(s.clone())),
        Expr::Bool(b) => Some(Value::Bool(*b)),
        Expr::Neg(inner) => match literal(inner)? {
            Value::Int(i) => Some(Value::Int(-i)),
            Value::Float(f) => Some(Value::Float(-f)),
            _ => None,
        },
        _ => None,
    }
}

#[cfg(test)]
mod stride_sample {
    use super::*;

    /// THE SAMPLE KEPT AS THE COLUMN IS READ IS THE STRIDE SAMPLE OF THE
    /// WHOLE COLUMN while no more than [`SAMPLE_HELD_MAX`] values are read,
    /// and holds no more than that past it, of the sample's size within a
    /// factor of two.
    #[test]
    fn the_sample_kept_as_the_column_is_read_is_the_stride_sample_of_the_whole_column() {
        for n in [0usize, 1, 7, STATS_SAMPLE - 1, STATS_SAMPLE, STATS_SAMPLE + 1, 3 * STATS_SAMPLE + 5, SAMPLE_HELD_MAX] {
            let values: Vec<Vec<u8>> = (0..n).map(|i| (i as u64).to_le_bytes().to_vec()).collect();
            let mut s = StrideSample::default();
            for v in &values {
                s.offer(v);
            }
            let whole: Vec<Vec<u8>> = values.iter().step_by(n.div_ceil(STATS_SAMPLE).max(1)).cloned().collect();
            assert_eq!(s.finish(), whole, "{n} values");
        }
        for n in [SAMPLE_HELD_MAX + 1, 5 * SAMPLE_HELD_MAX + 3] {
            let mut s = StrideSample::default();
            for i in 0..n {
                s.offer(&(i as u64).to_le_bytes());
                assert!(s.kept.len() <= SAMPLE_HELD_MAX, "{} values held of {n}", s.kept.len());
            }
            let got = s.finish();
            assert!(got.len() <= STATS_SAMPLE && got.len() * 2 >= STATS_SAMPLE, "{} sampled of {n}", got.len());
        }
    }
}
