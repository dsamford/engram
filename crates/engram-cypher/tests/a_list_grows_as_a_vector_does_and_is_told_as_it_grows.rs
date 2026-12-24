//! A list an expression builds grows as a vector of values does, and is told
//! to the statement's meter as it grows (ledger L-2622). Its first capacity is
//! four values; the evaluator tells the meter of its lists at every 4,096
//! values, never letting half of them go untold; a builder whose result's size
//! is known builds it in one buffer of that size — `replace` gives what
//! `str::replace` gives, from one buffer of its length; `toSet`, whose length
//! is bounded and not known, grows charged; and a list slice is charged before
//! it is made.

use std::cell::RefCell;
use std::collections::BTreeMap;
use std::sync::Arc;

use engram_cypher::{
    EvalError, ListAllowance, ListGrowth, Scope, Value, VarMap, eval, parse_expression, set_list_growth,
    set_list_meter,
};

std::thread_local! {
    /// What this thread's evaluations told the list meter, in order.
    static TOLD: RefCell<Vec<usize>> = const { RefCell::new(Vec::new()) };
    /// The capacities this thread's lists grew from, as told.
    static GREW_FROM: RefCell<Vec<usize>> = const { RefCell::new(Vec::new()) };
}

std::thread_local! {
    /// What this thread's evaluations told the engine, charges and advances,
    /// in their order.
    static EVENTS: RefCell<Vec<String>> = const { RefCell::new(Vec::new()) };
}

fn record_told(spent: usize) -> Result<(), EvalError> {
    TOLD.with(|t| t.borrow_mut().push(spent));
    EVENTS.with(|e| e.borrow_mut().push(format!("charged {spent}")));
    Ok(())
}

fn record_growth(old: usize, _new: usize) -> Result<(), EvalError> {
    GREW_FROM.with(|g| g.borrow_mut().push(old));
    Ok(())
}

fn record_advance(delta: isize) -> bool {
    EVENTS.with(|e| e.borrow_mut().push(format!("advance {delta}")));
    true
}

/// The recorders, set once for this test binary: each test's thread records
/// its own, from nothing.
fn listen() {
    set_list_meter(record_told);
    set_list_growth(ListGrowth { grew: record_growth, advance: record_advance });
    TOLD.with(|t| t.borrow_mut().clear());
    GREW_FROM.with(|g| g.borrow_mut().clear());
    EVENTS.with(|e| e.borrow_mut().clear());
}

/// A BUILT-IN'S ADVANCE IS TOLD BEFORE ITS CHARGE, and all of it taken back
/// once it is built: `range()` of 10,000 values, charged before it builds
/// them. Told after its charge, a reading between the two would find the
/// list charged and not yet made, and take it for memory the process holds.
#[test]
fn a_built_ins_advance_is_told_before_its_charge_and_taken_back_once_built() {
    listen();
    let _allowance = ListAllowance::install(Some(1 << 30));
    let answer = eval_of("size(range(1, 10000))", &BTreeMap::new());
    assert_eq!(answer, Value::Int(10_000), "the fixture: the range's length");
    let events = EVENTS.with(|e| e.borrow().clone());
    let advance = events.iter().position(|e| e == "advance 10000");
    let charge = events.iter().position(|e| e == "charged 10000");
    let (Some(advance), Some(charge)) = (advance, charge) else {
        panic!("the fixture: range(1, 10000) told its advance and its charge: {events:?}");
    };
    assert!(advance < charge, "a built-in's advance was told after its charge: {events:?}");
    let left: isize = events
        .iter()
        .filter_map(|e| e.strip_prefix("advance ").and_then(|d| d.parse::<isize>().ok()))
        .sum();
    assert_eq!(left, 0, "a built-in's advance was not all taken back once it was built: {events:?}");
}

fn eval_of(text: &str, params: &BTreeMap<String, Value>) -> Value {
    let vars = VarMap::new();
    let scope = Scope::over(params, &vars, None, None);
    let e = parse_expression(text).expect("parses");
    eval(&e, &scope).expect("evaluates")
}

/// A GROWING LIST'S FIRST CAPACITY IS FOUR VALUES, as a vector of values
/// takes it, and from there it doubles: a filtered comprehension of one to
/// nine values.
#[test]
fn a_growing_list_takes_four_values_at_its_first_allocation() {
    listen();
    let want = [4usize, 4, 4, 4, 8, 8, 8, 8, 16];
    for (n, want) in (1..=9).zip(want) {
        let Value::List(items) = eval_of(&format!("[x IN range(1, {n}) WHERE x > 0 | x]"), &BTreeMap::new()) else {
            panic!("the fixture: a comprehension is a list");
        };
        assert_eq!(items.len(), n, "the fixture: every value comes out");
        assert_eq!(
            items.capacity(),
            want,
            "a list of {n} values grown from nothing has a capacity of {}, not {want} as a vector's: four values at its \
             first allocation",
            items.capacity()
        );
    }
}

/// AN EVALUATION TELLS ITS LISTS AT EVERY 4,096 VALUES: a filtered
/// comprehension of 2^20 values over a range of 2^20, under a statement's
/// allowance, is told to the meter in steps of 4,096 values from the range's
/// own charge to its end.
#[test]
fn an_evaluation_tells_its_lists_at_every_4096_values() {
    listen();
    let _allowance = ListAllowance::install(Some(1 << 30));
    let n = 1usize << 20;
    let answer = eval_of(&format!("size([x IN range(1, {n}) WHERE x > 0 | x])"), &BTreeMap::new());
    assert_eq!(answer, Value::Int(n as i64), "the fixture: every value comes out");
    let told: Vec<usize> = TOLD.with(|t| t.borrow().iter().copied().filter(|&v| v > 0).collect());
    let first = *told.first().expect("the evaluation told the meter of its lists");
    assert!(first >= n, "the fixture: the range's own charge is told first, {first}");
    let largest_gap = told.windows(2).map(|w| w[1].saturating_sub(w[0])).max().unwrap_or(0);
    assert!(
        largest_gap <= 4_097,
        "an evaluation's lists went {largest_gap} values untold between two tells, past 4,096"
    );
    let last = *told.last().expect("told");
    assert!(last + 4_097 >= 2 * n, "the comprehension's values were not told to its end: {last} of {}", 2 * n);
}

/// A splitmix64 step: the random cases below are the same on every run.
fn next(state: &mut u64) -> u64 {
    *state = state.wrapping_add(0x9E37_79B9_7F4A_7C15);
    let mut z = *state;
    z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
    z ^ (z >> 31)
}

/// A string of up to `most` characters from a small alphabet: repeated
/// letters, so matches overlap, and characters of two, three and four bytes.
fn text(state: &mut u64, most: u64) -> String {
    const ALPHABET: [char; 6] = ['a', 'a', 'b', 'é', '日', '🙂'];
    let len = next(state) % (most + 1);
    (0..len).map(|_| ALPHABET[(next(state) % ALPHABET.len() as u64) as usize]).collect()
}

/// `replace` GIVES WHAT `str::replace` GIVES, FROM ONE BUFFER OF ITS
/// LENGTH: twenty thousand random strings, searches and replacements, among
/// them empty searches, overlapping matches and multi-byte characters, and
/// the cases each of those names written out.
#[test]
fn replace_gives_what_str_replace_gives_from_one_buffer_of_its_length() {
    const SEED: u64 = 0x2622_1222_0000_0001;
    let e = parse_expression("replace($s, $from, $to)").expect("parses");
    let check = |case: &str, s: &str, from: &str, to: &str| {
        let mut params = BTreeMap::new();
        params.insert("s".to_string(), Value::Str(s.to_string()));
        params.insert("from".to_string(), Value::Str(from.to_string()));
        params.insert("to".to_string(), Value::Str(to.to_string()));
        let vars = VarMap::new();
        let got = eval(&e, &Scope::over(&params, &vars, None, None)).expect("evaluates");
        let want = s.replace(from, to);
        let Value::Str(got) = got else {
            panic!("{case}: replace({s:?}, {from:?}, {to:?}) is no string: {got:?}");
        };
        assert_eq!(got, want, "{case}: replace({s:?}, {from:?}, {to:?}) gave otherwise than str::replace");
        assert_eq!(
            got.capacity(),
            want.len(),
            "{case}: replace({s:?}, {from:?}, {to:?}) was built in a buffer of {} bytes for a string of {}",
            got.capacity(),
            want.len()
        );
    };
    for (s, from, to) in [
        ("aaa", "aa", "b"),
        ("aaaa", "aa", "aaa"),
        ("abc", "", "-"),
        ("", "", "x"),
        ("", "a", "x"),
        ("日日本日", "日", "xy"),
        ("🙂a🙂", "🙂", ""),
        ("éé", "é", "é"),
        ("abab", "ab", ""),
    ] {
        check("a written case", s, from, to);
    }
    let mut state = SEED;
    for i in 0..20_000 {
        let (s, from, to) = (text(&mut state, 24), text(&mut state, 3), text(&mut state, 3));
        check(&format!("random case {i} of seed {SEED:#x}"), &s, &from, &to);
    }
}

/// `toSet` GROWS, CHARGED: what it keeps is bounded by its input, not known,
/// so past 4,096 values its growth is told before its buffer grows.
#[test]
fn to_set_grows_charged_past_4096_values() {
    listen();
    let _allowance = ListAllowance::install(Some(1 << 30));
    let answer = eval_of("size(apoc.coll.toSet(range(1, 4097)))", &BTreeMap::new());
    assert_eq!(answer, Value::Int(4_097), "the fixture: every value is kept");
    let grew = GREW_FROM.with(|g| g.borrow().clone());
    assert!(
        grew.contains(&4_096),
        "toSet grew uncharged from a capacity of 4,096 values: told only {grew:?}"
    );
}

/// A LIST SLICE IS CHARGED BEFORE IT IS MADE: a copy of 69,999 values of a
/// list a parameter holds, which no one charged.
#[test]
fn a_list_slice_is_charged_before_it_is_made() {
    listen();
    let _allowance = ListAllowance::install(Some(1 << 30));
    let mut params = BTreeMap::new();
    params.insert("xs".to_string(), Value::List(Arc::new((0..70_000).map(Value::Int).collect())));
    let answer = eval_of("size($xs[1..70000])", &params);
    assert_eq!(answer, Value::Int(69_999), "the fixture: the slice's length");
    let told = TOLD.with(|t| t.borrow().iter().copied().max().unwrap_or(0));
    assert!(told >= 69_999, "a slice of 69,999 values was not charged: the meter was told {told}");
}
