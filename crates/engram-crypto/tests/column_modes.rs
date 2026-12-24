//! The two column-encryption modes (security plan §6.5): exactly what each
//! answers, and a refusal that names the property and says why.

use engram_crypto::column::{ColumnMode, Mode, Randomized, Searchable, Shape};

/// The whole table, written out: a change to what a mode answers must change
/// this test, deliberately.
#[test]
fn an_encrypted_column_answers_only_the_shapes_its_mode_declares() {
    use Shape::*;
    let both = [Return, Set, Remove, IsNull];
    let searchable_only = [Equality, In, Distinct, GroupBy, IndexSeek];
    let neither = [
        Range, OrderBy, StartsWith, EndsWith, Contains, Regex, Trigram, FullText, MinMax,
    ];
    assert_eq!(
        both.len() + searchable_only.len() + neither.len(),
        Shape::ALL.len(),
        "every shape is classified"
    );
    for s in both {
        assert!(Mode::Randomized.permits(s).is_ok(), "{s:?}");
        assert!(Mode::Searchable.permits(s).is_ok(), "{s:?}");
    }
    for s in searchable_only {
        let r = Mode::Randomized.permits(s).expect_err("randomized refuses equality shapes");
        assert_eq!(r.needs, Some(Mode::Searchable), "{s:?} names the mode that would answer");
        assert!(Mode::Searchable.permits(s).is_ok(), "{s:?}");
    }
    for s in neither {
        for m in [Mode::Randomized, Mode::Searchable] {
            let r = m.permits(s).expect_err("no mode answers an order-dependent shape");
            assert_eq!(r.needs, None, "{s:?} under {m:?}: no mode would answer it");
        }
    }
}

#[test]
fn an_encrypted_column_refuses_a_range_predicate_by_name_and_says_why() {
    let r = Mode::Searchable.permits(Shape::Range).expect_err("refused");
    let text = r.explain("salary");
    assert!(text.contains("`salary`"), "{text}");
    assert!(text.contains("SEARCHABLE"), "{text}");
    assert!(text.contains("order-revealing encryption"), "{text}");
    assert!(text.contains("no encryption mode answers"), "{text}");

    let r = Mode::Randomized.permits(Shape::Equality).expect_err("refused");
    let text = r.explain("email");
    assert!(text.contains("`email`") && text.contains("RANDOMIZED"), "{text}");
    assert!(text.contains("SEARCHABLE column answers it"), "{text}");
}

#[test]
fn a_mode_survives_its_catalogue_byte_and_an_unknown_byte_is_refused() {
    for m in [Mode::Randomized, Mode::Searchable] {
        assert_eq!(Mode::from_byte(m.byte()), Some(m));
    }
    for b in [0u8, 3, 0x7F, 0xFF] {
        assert_eq!(Mode::from_byte(b), None, "byte {b}");
    }
}

#[test]
fn a_mode_type_carries_its_mode() {
    assert_eq!(Randomized::MODE, Mode::Randomized);
    assert_eq!(Searchable::MODE, Mode::Searchable);
}
