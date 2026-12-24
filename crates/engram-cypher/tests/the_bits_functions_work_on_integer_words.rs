#![allow(non_snake_case)]
//! `engram.bits.{and, or, xor, popcount}` — ENGRAM EXTENSIONS, not Neo4j
//! functions — for binary codes: an INTEGER is one 64-bit word in two's
//! complement, a `LIST<INTEGER>` a code of several words.
//!
//! The rules: two INTEGERs give an INTEGER, two equal-length lists the
//! element-wise list; null in, null out; a length mismatch, a non-integer and
//! a mixed INTEGER/LIST pair are errors, never a silent null. `popcount` counts
//! the set bits of the two's-complement word (`-1` is 64), summed over a list.
//!
//! And the relationship to Neo4j's `vector_distance(a, b, HAMMING)`, stated as
//! it actually holds: HAMMING counts differing ELEMENTS, `popcount(xor(a, b))`
//! differing BITS — equal only when every element is one bit.

use std::collections::BTreeMap;

use engram_cypher::eval::is_known_function;
use engram_cypher::{EvalError, Scope, Value, VarMap, eval, parse_expression};

fn try_eval(src: &str) -> Result<Value, EvalError> {
    let e = parse_expression(src).unwrap_or_else(|e| panic!("parse `{src}`: {e}"));
    let (params, vars) = (BTreeMap::new(), VarMap::new());
    eval(&e, &Scope::over(&params, &vars, None, None))
}

fn v(src: &str) -> Value {
    try_eval(src).unwrap_or_else(|e| panic!("eval `{src}`: {e}"))
}

fn int(src: &str) -> i64 {
    match v(src) {
        Value::Int(i) => i,
        other => panic!("`{src}` must be an INTEGER, got {other:?}"),
    }
}

fn ints(xs: &[i64]) -> Value {
    Value::List(xs.iter().map(|x| Value::Int(*x)).collect::<Vec<_>>().into())
}

/// The refusal `src` must raise — an Err, never an Ok(Null).
fn err(src: &str) -> EvalError {
    match try_eval(src) {
        Err(e) => e,
        Ok(got) => panic!("`{src}` must be refused, got {got:?}"),
    }
}

/// A Cypher literal for any i64 — `i64::MIN` has no literal of its own (its
/// magnitude overflows before the minus applies), so it is spelled as a sum.
fn lit(w: i64) -> String {
    if w == i64::MIN {
        "(-9223372036854775807 - 1)".to_string()
    } else {
        w.to_string()
    }
}

fn list_lit(ws: &[i64]) -> String {
    let parts: Vec<String> = ws.iter().map(|w| lit(*w)).collect();
    format!("[{}]", parts.join(", "))
}

// ─── Integers ───────────────────────────────────────────────────────────────

#[test]
fn and_or_xor_of_two_integers_are_their_bitwise_results() {
    // 0b1100 and 0b1010.
    assert_eq!(int("engram.bits.and(12, 10)"), 8);
    assert_eq!(int("engram.bits.or(12, 10)"), 14);
    assert_eq!(int("engram.bits.xor(12, 10)"), 6);
    // Two's complement: -1 is every bit, -8 is ...11111000.
    assert_eq!(int("engram.bits.and(-1, 255)"), 255);
    assert_eq!(int("engram.bits.and(-8, 7)"), 0);
    assert_eq!(int("engram.bits.or(-8, 7)"), -1);
    assert_eq!(int("engram.bits.xor(-1, 0)"), -1);
    assert_eq!(int("engram.bits.xor(5, 5)"), 0);
    assert_eq!(
        int("engram.bits.or(-9223372036854775807 - 1, 1)"),
        i64::MIN + 1,
        "the sign bit is an ordinary bit"
    );
}

#[test]
fn popcount_counts_the_set_bits_of_the_twos_complement_word() {
    assert_eq!(int("engram.bits.popcount(0)"), 0);
    assert_eq!(int("engram.bits.popcount(1)"), 1);
    assert_eq!(int("engram.bits.popcount(255)"), 8);
    assert_eq!(int("engram.bits.popcount(-1)"), 64);
    assert_eq!(int("engram.bits.popcount(-2)"), 63);
    assert_eq!(int("engram.bits.popcount(-9223372036854775807 - 1)"), 1);
    assert_eq!(int("engram.bits.popcount(9223372036854775807)"), 63);
    assert_eq!(int("engram.bits.popcount(0x5555555555555555)"), 32);
}

// ─── Lists ──────────────────────────────────────────────────────────────────

#[test]
fn on_two_lists_they_work_element_wise() {
    assert_eq!(v("engram.bits.and([12, -1], [10, 3])"), ints(&[8, 3]));
    assert_eq!(v("engram.bits.or([12, -8], [10, 7])"), ints(&[14, -1]));
    assert_eq!(
        v("engram.bits.xor([12, 5, 0], [10, 5, -1])"),
        ints(&[6, 0, -1])
    );
    // An empty code is a code: the element-wise result of nothing.
    assert_eq!(v("engram.bits.xor([], [])"), ints(&[]));
}

#[test]
fn popcount_of_a_list_is_the_sum_over_its_words() {
    assert_eq!(int("engram.bits.popcount([1, 3, 7])"), 6);
    assert_eq!(int("engram.bits.popcount([-1, -1])"), 128);
    assert_eq!(int("engram.bits.popcount([0, 0, 0])"), 0);
    assert_eq!(int("engram.bits.popcount([])"), 0);
}

// ─── Nulls and refusals ─────────────────────────────────────────────────────

#[test]
fn a_null_argument_answers_null() {
    for src in [
        "engram.bits.and(null, 1)",
        "engram.bits.or(1, null)",
        "engram.bits.xor(null, null)",
        "engram.bits.and(null, [1, 2])",
        "engram.bits.xor([1, 2], null)",
        "engram.bits.popcount(null)",
    ] {
        assert_eq!(v(src), Value::Null, "{src}");
    }
}

#[test]
fn a_length_mismatch_is_an_error() {
    for src in [
        "engram.bits.and([1, 2], [1])",
        "engram.bits.or([], [1])",
        "engram.bits.xor([1, 2, 3], [1, 2])",
    ] {
        let e = err(src);
        assert!(e.to_string().contains("same length"), "{src}: {e}");
    }
}

#[test]
fn a_non_integer_is_refused_never_truncated_or_skipped() {
    // An element that is not an integer, by position.
    for src in [
        "engram.bits.and([1, 2.0], [1, 2])",
        "engram.bits.or([1, 2], [1, null])",
        "engram.bits.xor(['a'], [1])",
        "engram.bits.popcount([1, 2.5])",
        "engram.bits.popcount([null])",
        "engram.bits.popcount([true])",
    ] {
        let e = err(src);
        assert!(e.to_string().contains("LIST<INTEGER>"), "{src}: {e}");
    }
    // A scalar that is not an integer — even an integral float — or a mixed
    // INTEGER / LIST pair.
    for src in [
        "engram.bits.and(1.0, 2)",
        "engram.bits.or('1', 2)",
        "engram.bits.xor(true, 1)",
        "engram.bits.and(1, [1])",
        "engram.bits.xor([1], 1)",
        "engram.bits.popcount(1.5)",
        "engram.bits.popcount('abc')",
        "engram.bits.popcount({w: 1})",
    ] {
        let e = err(src);
        assert!(
            matches!(e, EvalError::Function { .. }) && e.to_string().contains("INTEGER"),
            "{src}: {e}"
        );
    }
}

#[test]
fn the_wrong_number_of_arguments_is_refused() {
    for src in [
        "engram.bits.and(1)",
        "engram.bits.or(1, 2, 3)",
        "engram.bits.xor()",
        "engram.bits.popcount(1, 2)",
    ] {
        let e = err(src);
        assert!(e.to_string().contains("argument"), "{src}: {e}");
    }
}

#[test]
fn the_names_are_known_and_matched_case_insensitively() {
    for name in [
        "engram.bits.and",
        "engram.bits.or",
        "engram.bits.xor",
        "engram.bits.popcount",
    ] {
        assert!(is_known_function(name), "{name}");
    }
    assert!(!is_known_function("engram.bits.not"));
    assert_eq!(int("ENGRAM.Bits.POPCOUNT(3)"), 2);
    // `AND`, `OR` and `XOR` are reserved words; as the last segment of a
    // function name they are read as the name, in any case, quoted or not.
    assert_eq!(int("Engram.BITS.XOR(3, 1)"), 2);
    assert_eq!(int("engram.bits.And(3, 1)"), 1);
    assert_eq!(int("engram.bits.`or`(2, 1)"), 3);
}

// ─── The relationship to HAMMING ────────────────────────────────────────────

/// `vector_distance(a, b, HAMMING)` is Neo4j's, and Neo4j's HAMMING counts the
/// DIMENSIONS in which the vectors differ (`DefaultVectorUtilSupport.
/// hammingDistance`: `vector1.floatValue(i) != vector2.floatValue(i)`), not
/// the differing BITS. So the two agree exactly where every element is a
/// single bit — a 0/1 code — and nowhere else:
///
/// - on 0/1 codes, `HAMMING = popcount(xor(a, b))`;
/// - on any integer code, HAMMING is the number of NONZERO words of
///   `xor(a, b)`, and never more than `popcount(xor(a, b))`;
/// - past 2²⁴, HAMMING compares the coordinates as f32 (as Neo4j does), so two
///   different integers can count as equal there while their `xor` is not 0.
#[test]
fn hamming_counts_differing_elements_and_popcount_of_xor_counts_differing_bits() {
    let q = |a: &str, b: &str| {
        let hamming = match v(&format!("vector_distance({a}, {b}, 'HAMMING')")) {
            Value::Float(x) => x,
            other => panic!("{other:?}"),
        };
        let bits = int(&format!("engram.bits.popcount(engram.bits.xor({a}, {b}))"));
        let words = int(&format!(
            "size([w IN engram.bits.xor({a}, {b}) WHERE w <> 0])"
        ));
        (hamming, bits, words)
    };
    // A concrete split: one differing element, two differing bits in it.
    assert_eq!(q("[3, 0]", "[0, 0]"), (1.0, 2, 1));

    let mut rng = Rng(0xB175_B175_0DD5_EED5);
    for round in 0..200 {
        let n = 1 + (rng.next() % 40) as usize;
        // 0/1 codes: equal.
        let a: Vec<i64> = (0..n).map(|_| (rng.next() & 1) as i64).collect();
        let b: Vec<i64> = (0..n).map(|_| (rng.next() & 1) as i64).collect();
        let (hamming, bits, words) = q(&list_lit(&a), &list_lit(&b));
        assert_eq!(hamming, bits as f64, "round {round}: 0/1 codes");
        assert_eq!(bits, words, "round {round}");
        // Multi-bit words within f32's exact integers (|w| < 2^24): HAMMING
        // counts the nonzero xor words, and popcount is at least that.
        let a: Vec<i64> = (0..n).map(|_| (rng.next() % (1 << 24)) as i64).collect();
        let b: Vec<i64> = a
            .iter()
            .map(|w| {
                if rng.next().is_multiple_of(3) {
                    *w
                } else {
                    w ^ (1 + (rng.next() % 0xFF) as i64)
                }
            })
            .collect();
        let (hamming, bits, words) = q(&list_lit(&a), &list_lit(&b));
        assert_eq!(hamming, words as f64, "round {round}: nonzero xor words");
        assert!(bits >= words, "round {round}: {bits} < {words}");
    }
    // Past 2^24 an f32 cannot tell 16777217 from 16777216: Neo4j's HAMMING
    // sees no difference, the bit functions see one bit.
    assert_eq!(q("[16777217]", "[16777216]"), (0.0, 1, 1));
}

// ─── Identities over random words ───────────────────────────────────────────

/// A fixed-seed xorshift64: the same words on every run and every machine.
struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        self.0 = x;
        x
    }

    fn word(&mut self) -> i64 {
        self.next() as i64
    }
}

/// The Boolean-algebra identities, over random 64-bit words and codes: each
/// operation is Rust's own on the two's-complement word, and the counts obey
/// inclusion–exclusion — `popcount(a) + popcount(b) = popcount(a | b) +
/// popcount(a & b)`, so the Hamming distance between two codes is
/// `popcount(a) + popcount(b) - 2 · popcount(a & b)`.
#[test]
fn the_operations_obey_the_bitwise_identities_over_random_words() {
    let mut rng = Rng(0x1234_5678_9ABC_DEF1);
    for round in 0..200 {
        let (a, b) = (rng.word(), rng.word());
        let (la, lb) = (lit(a), lit(b));
        assert_eq!(
            int(&format!("engram.bits.and({la}, {lb})")),
            a & b,
            "round {round}"
        );
        assert_eq!(
            int(&format!("engram.bits.or({la}, {lb})")),
            a | b,
            "round {round}"
        );
        assert_eq!(
            int(&format!("engram.bits.xor({la}, {lb})")),
            a ^ b,
            "round {round}"
        );
        assert_eq!(
            int(&format!("engram.bits.popcount({la})")),
            i64::from(a.count_ones()),
            "round {round}"
        );

        let n = (rng.next() % 16) as usize;
        let xs: Vec<i64> = (0..n).map(|_| rng.word()).collect();
        let ys: Vec<i64> = (0..n).map(|_| rng.word()).collect();
        let (lx, ly) = (list_lit(&xs), list_lit(&ys));
        let pc = |e: String| int(&format!("engram.bits.popcount({e})"));
        let (px, py) = (pc(lx.clone()), pc(ly.clone()));
        let p_or = pc(format!("engram.bits.or({lx}, {ly})"));
        let p_and = pc(format!("engram.bits.and({lx}, {ly})"));
        let p_xor = pc(format!("engram.bits.xor({lx}, {ly})"));
        assert_eq!(px + py, p_or + p_and, "round {round}: inclusion-exclusion");
        assert_eq!(
            p_xor,
            px + py - 2 * p_and,
            "round {round}: Hamming by counts"
        );
        let want: i64 = xs
            .iter()
            .zip(&ys)
            .map(|(x, y)| i64::from((x ^ y).count_ones()))
            .sum();
        assert_eq!(p_xor, want, "round {round}");
    }
}
