//! The recall benchmark over vectors a client encrypted before sending them
//! (remediation plan D17), held to what it claims: a key holder decrypts what
//! it encrypted; scale with a permutation or a rotation alone keeps every
//! neighbour; the noise costs recall as it grows; cosine over the ciphertexts
//! keeps the order the scheme preserves, so the index needs no euclidean
//! metric of its own; a query under another key finds almost none of its
//! neighbours, and under a key of scale alone every one; whoever reads both
//! keys' vectors puts a permutation's components back in order without
//! plaintext, and not a rotation's; a permutation and a rotation of one seed
//! differ by their key alone, noise and all, so the eigenvector observer
//! reads a rotation exactly as it reads a permutation, and where it recovers
//! neither the report says its figure against the rotation shows nothing
//! about a stronger observer; on a corpus of articles, whose documents each
//! tenant holds passages of, it recovers the permutation, and the rotation
//! with it; and known plaintext pairs recover the vectors they did not
//! include, under either key.
//!
//! The corpora are small and seeded, so every figure is the same on every
//! run; the bounds leave room for a change of corpus, not for chance.

use std::process::Command;
use std::sync::OnceLock;

use engram_bench::dcpe::{self, Corpus, Key, KeyForm, Report, Sweep};
use engram_cypher::Value;
use engram_cypher::json::from_json;

/// The corpus every test sweeps: 1,000 unit vectors of 32 components and
/// intrinsic dimension 8, and 40 held-out queries.
fn corpus() -> Corpus {
    Corpus::stand_in(1000, 32, 8, 7, 40).expect("the stand-in is generated")
}

/// The noise levels the sweep measures.
const BETAS: &[f64] = &[0.0, 0.5, 1.0, 2.0, 4.0];

/// The two forms of key a component-moving key takes.
const MOVED: [KeyForm; 2] = [KeyForm::Permutation, KeyForm::Rotation];

fn sweep(betas: &[f64], forms: &[KeyForm]) -> Report {
    dcpe::run(
        &corpus(),
        &Sweep {
            k: 10,
            betas: betas.to_vec(),
            known_pairs: vec![4, 64],
            key_seed: 11,
            forms: forms.to_vec(),
        },
    )
    .expect("the sweep runs")
}

/// The sweep under keys that permute and keys that rotate, measured once for
/// every test that reads it: each `β` of each form builds an HNSW, which an
/// unoptimised build pays for by the second.
fn measured() -> &'static Report {
    static SWEEP: OnceLock<Report> = OnceLock::new();
    SWEEP.get_or_init(|| sweep(BETAS, &MOVED))
}

/// Every row of `form` in the sweep.
fn rows(form: KeyForm) -> &'static [dcpe::BetaRow] {
    measured().rows(form).expect("the form was swept")
}

/// The row of `β` under `form`.
fn row(form: KeyForm, beta: f64) -> &'static dcpe::BetaRow {
    rows(form).iter().find(|r| r.beta == beta).expect("the beta was swept")
}

#[test]
fn a_key_holder_decrypts_every_vector_it_encrypted() {
    let c = corpus();
    for form in [KeyForm::Scale, KeyForm::Permutation, KeyForm::Rotation] {
        let key = Key::derive(11, c.base.dim, form);
        for i in 0..50 {
            let m = c.base.row(i);
            let ct = key.encrypt(m, 0.5, i as u64);
            assert_ne!(ct.as_slice(), m, "{form:?}: row {i} was not changed by its encryption");
            let back = key.decrypt(&ct, 0.5, i as u64);
            let err = back.iter().zip(m).map(|(a, b)| (a - b).abs()).fold(0.0, f64::max);
            assert!(err < 1e-12, "{form:?}: row {i} decrypts {err} away from its plaintext");
        }
    }
}

#[test]
fn scale_and_permutation_alone_keep_every_neighbour() {
    let r = measured();
    assert!(r.failures.is_empty(), "{:?}", r.failures);
    assert_eq!(r.plaintext.cosine_exact, 1.0, "the exact arm over the plaintext: {r:?}");
    let row = row(KeyForm::Permutation, 0.0);
    assert_eq!(row.recalls.cosine_exact, 1.0, "cosine over scaled, permuted vectors: {row:?}");
    assert_eq!(row.recalls.euclidean_exact, 1.0, "distance over scaled, permuted vectors: {row:?}");
}

#[test]
fn scale_and_rotation_alone_keep_every_neighbour() {
    // A rotation changes no cosine and no distance within one key, as a
    // permutation does not: its own key's queries find every neighbour.
    let r = measured();
    assert!(r.failures.is_empty(), "{:?}", r.failures);
    let row = row(KeyForm::Rotation, 0.0);
    assert_eq!(row.recalls.cosine_exact, 1.0, "cosine over scaled, rotated vectors: {row:?}");
    assert_eq!(row.recalls.euclidean_exact, 1.0, "distance over scaled, rotated vectors: {row:?}");
}

#[test]
fn recall_falls_as_the_noise_grows() {
    let r = measured();
    assert!(r.failures.is_empty(), "{:?}", r.failures);
    for form in MOVED {
        let exact: Vec<f64> = rows(form).iter().map(|row| row.recalls.cosine_exact).collect();
        for w in exact.windows(2) {
            assert!(w[1] <= w[0] + 0.02, "{form:?}: recall rose with the noise: {exact:?}");
        }
        assert!(
            exact[exact.len() - 1] < 0.5,
            "{form:?}: the largest noise kept most neighbours, so the sweep does not reach where \
             the scheme stops answering: {exact:?}"
        );
        for row in rows(form) {
            assert!(
                row.recalls.cosine_ann <= row.recalls.cosine_exact + 0.05,
                "{form:?}: the index found more true neighbours than an exhaustive scan of the same \
                 ciphertexts: {row:?}"
            );
        }
    }
}

#[test]
fn cosine_over_the_ciphertexts_keeps_the_order_the_scheme_preserves() {
    let r = measured();
    for form in MOVED {
        for row in rows(form) {
            assert!(
                row.recalls.cosine_exact >= row.recalls.euclidean_exact - 0.02,
                "{form:?}: cosine lost neighbours the distance kept: {row:?}"
            );
        }
    }
    assert!(!r.cosine_degrades(), "cosine gap {}: {r:?}", r.cosine_gap());
}

#[test]
fn a_query_under_another_key_finds_almost_none_of_its_neighbours() {
    // Not always chance: one key's permutation read through another's can
    // line up some of the components' shared structure, and this pair of
    // permuted keys is the worst of four measured (at beta 0: 0.0675, where
    // an unrelated query finds 0.01; the other three pairs 0.005 to 0.0125).
    // Never one in ten, where its own key finds every one; and a rotation
    // separates its keys as a permutation does.
    let r = measured();
    for form in MOVED {
        for row in rows(form) {
            assert!(
                row.other_key <= 0.1,
                "{form:?}: a query encrypted under another key found {} of its true neighbours at \
                 beta {} (an unrelated query finds {}, k / n is {}): the keys do not separate",
                row.other_key,
                row.beta,
                r.unrelated,
                r.chance
            );
        }
    }
    assert!(r.unrelated <= 0.05, "an unrelated query found {} of a query's neighbours", r.unrelated);
}

#[test]
fn whoever_reads_both_tenants_vectors_puts_a_misrouted_query_back_in_order() {
    // The secret order stops a misroute, not an observer of both tenants'
    // stored vectors: a permutation leaves every component's variance and
    // covariances as they were, so matching them across the two sets, with
    // no plaintext, restores the order, and the misrouted query, reordered
    // by the match, finds most of what its own key finds.
    let r = measured();
    assert!(r.failures.is_empty(), "{:?}", r.failures);
    for beta in [0.0, 0.5, 1.0] {
        let row = row(KeyForm::Permutation, beta);
        let seen = &row.by_components;
        assert!(
            seen.components >= 0.9,
            "at beta {beta} the observer's match placed only {} of the components: {row:?}",
            seen.components
        );
        assert!(
            seen.recall >= 0.8 * row.recalls.cosine_exact,
            "at beta {beta} the misrouted query, reordered by the observer's match ({} of the \
             components placed), found {} of its neighbours where its own key found {}: {row:?}",
            seen.components,
            seen.recall,
            row.recalls.cosine_exact
        );
        assert!(seen.recall > row.other_key + 0.5, "the match recovered nothing: {row:?}");
    }
}

#[test]
fn a_rotation_hides_the_component_statistics_a_permutation_leaves() {
    // A rotation mixes every component into every other, so no ciphertext
    // component keeps a plaintext component's statistics for the observer
    // to match: its match places none of them, and the misrouted query it
    // reorders finds no more than the misroute alone, where under the
    // permutation the same observer restored the order.
    let r = measured();
    assert!(r.failures.is_empty(), "{:?}", r.failures);
    for row in rows(KeyForm::Rotation) {
        let seen = &row.by_components;
        assert_eq!(
            seen.components, 0.0,
            "at beta {} the observer's match rebuilt {} of a rotation's components: {row:?}",
            row.beta, seen.components
        );
        assert!(
            seen.recall <= 0.1,
            "at beta {} the misrouted query, reordered by the observer's match, found {} of its \
             neighbours under a rotation: {row:?}",
            row.beta,
            seen.recall
        );
    }
    let (permuted, rotated) = (row(KeyForm::Permutation, 0.0), row(KeyForm::Rotation, 0.0));
    assert!(
        rotated.by_components.recall + 0.5 < permuted.by_components.recall,
        "the observer found as much under the rotation as under the permutation: {rotated:?} {permuted:?}"
    );
}

#[test]
fn the_eigenvector_observer_reads_a_rotation_as_it_reads_a_permutation() {
    // It lines up the two sets' covariance eigenvectors, which any orthogonal
    // key carries along unchanged, and refines that by nearest neighbours,
    // which no orthogonal key changes either. A rotation and a permutation of
    // one seed give it the same vectors, noise and all, each tenant's set
    // turned by an orthogonal map of its own, so at every beta it finds the
    // same under both, paired and refined, and with embeddings of its own,
    // to rounding: even on the stand-in, where it finds nothing.
    let r = measured();
    assert!(r.failures.is_empty(), "{:?}", r.failures);
    for beta in BETAS {
        let (p, q) = (row(KeyForm::Permutation, *beta), row(KeyForm::Rotation, *beta));
        let held = [
            ("paired map", p.by_eigenvectors.recall, q.by_eigenvectors.recall),
            ("paired map's carry", p.by_eigenvectors.carried, q.by_eigenvectors.carried),
            ("refined map", p.by_neighbours.recall, q.by_neighbours.recall),
            ("refined map's carry", p.by_neighbours.carried, q.by_neighbours.carried),
            ("paired map, with its own embeddings,", p.by_reference.paired, q.by_reference.paired),
            ("refined map, with its own embeddings,", p.by_reference.refined, q.by_reference.refined),
        ];
        for (what, a, b) in held {
            assert!(
                (a - b).abs() <= 1e-9,
                "at beta {beta} the eigenvector observer's {what} found {a} under the permutation \
                 and {b} under the rotation"
            );
        }
        // It reads the same signs under both, so its searches start alike:
        // the cuts that drop a start under one form drop it under the other.
        assert_eq!(
            (p.starts, p.by_reference.starts),
            (q.starts, q.by_reference.starts),
            "at beta {beta} the refinements searched different numbers of starts under the two forms"
        );
    }
}

#[test]
fn a_permutation_and_a_rotation_of_one_seed_differ_by_their_key_alone() {
    // The permutation is the rotation's control, so at every beta the two
    // arms must see the same vectors and the same noise up to an orthogonal
    // map of each tenant's set. What reads one tenant's vectors alone finds
    // the same under both: the own key's exhaustive scans, which an
    // orthogonal map changes no cosine and no distance of, and the known
    // pairs' recovery, which is linear. (The eigenvector observer is held to
    // the same in the_eigenvector_observer_reads_a_rotation_as_it_reads_a_permutation.)
    let r = measured();
    assert!(r.failures.is_empty(), "{:?}", r.failures);
    for beta in BETAS {
        let (p, q) = (row(KeyForm::Permutation, *beta), row(KeyForm::Rotation, *beta));
        let held = [
            ("the own key's cosine scan", p.recalls.cosine_exact, q.recalls.cosine_exact),
            ("the own key's distance scan", p.recalls.euclidean_exact, q.recalls.euclidean_exact),
        ];
        for (what, a, b) in held {
            assert!(
                (a - b).abs() <= 1e-9,
                "at beta {beta} {what} found {a} under the permutation and {b} under the rotation"
            );
        }
        for ((pairs, a), (_, b)) in p.recovered.iter().zip(&q.recovered) {
            assert!(
                (a - b).abs() <= 1e-9,
                "at beta {beta} {pairs} known pairs recovered {a} under the permutation and {b} under the rotation"
            );
        }
    }
}

#[test]
fn on_the_stand_in_the_eigenvector_observer_fails_its_control_and_bounds_nothing() {
    // The stand-in's latent factors are symmetric about zero, so no
    // principal axis has a mean or a third moment to read its sign from, and
    // it has no documents, so no vector of one half lies nearer one of the
    // other than its own neighbours do: the eigenvector observer, paired or
    // refined, cannot line up the permutation, which the component observer
    // does, and its figure against the rotation is then no evidence that the
    // rotation holds. The report says so, at every beta.
    let r = measured();
    let control = r.control();
    assert_eq!(control.len(), BETAS.len(), "a control per beta: {control:?}");
    for c in &control {
        let permuted = row(KeyForm::Permutation, c.beta);
        assert_eq!(c.own, permuted.recalls.cosine_exact, "{c:?}");
        assert_eq!(c.found, permuted.by_neighbours.recall, "{c:?}");
        // A miss, not a beta with nothing to recover: the own key's queries
        // found at least five times what an answer to another question
        // finds.
        assert!(c.recoverable, "at beta {} there was nothing to recover: {c:?}", c.beta);
        assert!(
            !c.passed,
            "at beta {} the eigenvector observer found {} of the permutation's misrouted \
             neighbours where its own key found {}: {c:?}",
            c.beta, c.found, c.own
        );
        let rotated = row(KeyForm::Rotation, c.beta);
        assert_eq!(
            (c.rotated, c.rotated_own),
            (rotated.by_neighbours.recall, rotated.recalls.cosine_exact),
            "{c:?}"
        );
        assert!(!c.rotation_recovered, "the stand-in's rotation was recovered: {c:?}");
    }
    assert!(r.bounded_betas().is_empty(), "{:?}", r.bounded_betas());
}

/// A corpus of articles: 1,000 unit vectors of 32 components and 40
/// held-out queries, each one of ten paragraphs of an article, around a
/// direction every article shares, as a real corpus's passages are.
fn articles() -> Corpus {
    Corpus::articles(1000, 32, 8, 10, 7, 40).expect("the articles are generated")
}

/// The articles swept under keys that permute and keys that rotate, at the
/// `β`s where the scheme still keeps most neighbours.
fn articles_measured() -> &'static Report {
    static SWEEP: OnceLock<Report> = OnceLock::new();
    SWEEP.get_or_init(|| {
        dcpe::run(
            &articles(),
            &Sweep {
                k: 10,
                betas: vec![0.0, 0.5],
                known_pairs: vec![64],
                key_seed: 11,
                forms: MOVED.to_vec(),
            },
        )
        .expect("the sweep runs")
    })
}

#[test]
fn on_a_corpus_of_articles_the_eigenvector_observer_recovers_the_permutation_so_its_rotation_figure_counts() {
    // A real corpus has what the stand-in lacks: a direction its vectors
    // share, to sign the principal axes by, and passages of one document in
    // both tenants' sets, which lie nearer each other than anything else.
    // There the eigenvector observer must recover the permutation, as the
    // component observer does, before what it finds against the rotation is
    // evidence of what a rotation keeps.
    let r = articles_measured();
    assert!(r.failures.is_empty(), "{:?}", r.failures);
    let control = r.control();
    assert_eq!(control.len(), 2, "a control per beta: {control:?}");
    for c in &control {
        assert!(
            c.passed,
            "at beta {} the eigenvector observer found {} of the permutation's misrouted neighbours \
             where its own key found {}: it did not recover the permutation (the bar is {} of it)",
            c.beta,
            c.found,
            c.own,
            dcpe::CONTROL_SHARE
        );
    }
    assert_eq!(r.bounded_betas(), [0.0, 0.5]);
}

/// The row of `β` under `form` in the articles' sweep.
fn articles_row(form: KeyForm, beta: f64) -> &'static dcpe::BetaRow {
    articles_measured()
        .rows(form)
        .expect("the form was swept")
        .iter()
        .find(|r| r.beta == beta)
        .expect("the beta was swept")
}

#[test]
fn on_a_corpus_of_articles_a_rotation_keeps_no_more_from_the_eigenvector_observer_than_a_permutation() {
    // The rotation stops the component observer, which the permutation falls
    // to, and not the eigenvector observer: refined, its map puts the
    // misrouted queries back in order under the rotation as under the
    // permutation, and carries the other tenant's stored vectors close to
    // where the keys' own map takes them. Its pairing alone falls short under
    // both; the refinement is what recovers them.
    let r = articles_measured();
    assert!(r.failures.is_empty(), "{:?}", r.failures);
    for beta in [0.0, 0.5] {
        let (p, q) = (articles_row(KeyForm::Permutation, beta), articles_row(KeyForm::Rotation, beta));
        for (form, row) in [(KeyForm::Permutation, p), (KeyForm::Rotation, q)] {
            let own = row.recalls.cosine_exact;
            assert!(
                row.by_eigenvectors.recall < dcpe::CONTROL_SHARE * own,
                "{form:?} at beta {beta}: the pairing alone found {} where its own key found {own}: {row:?}",
                row.by_eigenvectors.recall
            );
            assert!(
                row.by_neighbours.recall >= dcpe::CONTROL_SHARE * own,
                "{form:?} at beta {beta}: the refined map found only {} where its own key found {own}: \
                 {row:?}",
                row.by_neighbours.recall
            );
            assert!(
                row.by_neighbours.carried >= 0.9,
                "{form:?} at beta {beta}: the refined map carried the other tenant's vectors only to \
                 cosine {}: {row:?}",
                row.by_neighbours.carried
            );
        }
        assert!(
            (p.by_neighbours.recall - q.by_neighbours.recall).abs() <= 0.05,
            "at beta {beta} the refined map found {} under the permutation and {} under the rotation",
            p.by_neighbours.recall,
            q.by_neighbours.recall
        );
        for (form, row) in [(KeyForm::Permutation, p), (KeyForm::Rotation, q)] {
            // Embeddings of the observer's own, in the clear, serve it as
            // well as another tenant's vectors: its map takes the stored
            // vectors to within a whisker of their plaintexts.
            let seen = row.by_reference;
            assert!(
                seen.refined >= 0.95 && seen.paired < seen.refined,
                "{form:?} at beta {beta}: with embeddings of its own the observer took the stored \
                 vectors to cosine {} of their plaintexts refined, and {} paired: {row:?}",
                seen.refined,
                seen.paired
            );
        }
        assert!(
            q.by_components.recall <= 0.1 && p.by_components.recall >= dcpe::CONTROL_SHARE * p.recalls.cosine_exact,
            "at beta {beta} the component observer found {} under the permutation and {} under the \
             rotation",
            p.by_components.recall,
            q.by_components.recall
        );
    }
}

#[test]
fn scale_alone_does_not_tell_two_keys_apart() {
    // Cosine ignores scale, so two keys that differ only in their scale give
    // a misrouted query its true neighbours. What separates keys against a
    // misroute is the secret permutation or rotation; this measures why the
    // key holds one.
    let r = sweep(&[0.0], &[KeyForm::Scale]);
    let rows = r.rows(KeyForm::Scale).expect("the form was swept");
    assert!(
        rows[0].other_key > 0.9,
        "a query under another scale-only key found only {} of its neighbours",
        rows[0].other_key
    );
    assert!(r.control().is_empty(), "a control without a permutation and a rotation: {:?}", r.control());
}

#[test]
fn known_plaintext_pairs_recover_the_vectors_they_did_not_include() {
    for form in MOVED {
        let row = row(form, 0.5);
        let at = |pairs: usize| {
            row.recovered
                .iter()
                .find(|(p, _)| *p == pairs)
                .map(|(_, cos)| *cos)
                .expect("the pair count was measured")
        };
        assert!(at(64) > 0.9, "{form:?}: 64 known pairs recovered vectors only to cosine {}: {row:?}", at(64));
        assert!(at(4) < at(64), "{form:?}: 4 pairs recovered as much as 64: {row:?}");
    }
}

#[test]
fn the_binary_reports_every_beta_it_was_asked_for() {
    let dir = std::env::temp_dir().join(format!("encrecall-test-{}", std::process::id()));
    std::fs::create_dir_all(&dir).expect("a scratch directory");
    let out = dir.join("encrecall.json");
    let o = Command::new(env!("CARGO_BIN_EXE_encrecall"))
        .args([
            "--dataset",
            "lowrank:1000:16:3:4",
            "--queries",
            "20",
            "--k",
            "10",
            "--betas",
            "0,1",
            "--known-pairs",
            "32",
            "--json",
            out.to_str().expect("utf-8 path"),
        ])
        .output()
        .expect("encrecall runs");
    let stderr = String::from_utf8_lossy(&o.stderr).into_owned();
    assert_eq!(o.status.code(), Some(0), "{stderr}");
    let text = std::fs::read_to_string(&out).expect("the document was written");
    let _ = std::fs::remove_dir_all(&dir);
    let Value::Map(m) = from_json(&text).expect("the document parses") else {
        panic!("not an object: {text}");
    };
    assert_eq!(m.get("workload"), Some(&Value::Str("encrecall".into())));
    let Some(Value::List(keys)) = m.get("keys") else {
        panic!("no keys: {text}");
    };
    // Unless told otherwise a run measures the permutation and the rotation.
    let forms: Vec<&Value> = keys
        .iter()
        .map(|k| match k {
            Value::Map(k) => k.get("form").expect("a key arm names its form"),
            other => panic!("a key arm is {other:?}"),
        })
        .collect();
    assert_eq!(
        forms,
        [&Value::Str("permutation".into()), &Value::Str("rotation".into())],
        "{text}"
    );
    for k in keys.iter() {
        let Value::Map(k) = k else { unreachable!() };
        let Some(Value::List(rows)) = k.get("betas") else {
            panic!("no betas: {text}");
        };
        let betas: Vec<f64> = rows
            .iter()
            .map(|r| match r {
                Value::Map(r) => match r.get("beta") {
                    Some(Value::Float(b)) => *b,
                    other => panic!("a row's beta is {other:?}"),
                },
                other => panic!("a row is {other:?}"),
            })
            .collect();
        assert_eq!(betas, [0.0, 1.0]);
        for r in rows.iter() {
            let Value::Map(r) = r else { unreachable!() };
            assert!(matches!(r.get("other_key"), Some(Value::Float(_))), "a row has no other_key: {text}");
            for observer in ["by_components", "by_eigenvectors", "by_neighbours"] {
                let Some(Value::Map(seen)) = r.get(observer) else {
                    panic!("a row has no {observer}: {text}");
                };
                for field in ["recall", "components", "carried"] {
                    assert!(matches!(seen.get(field), Some(Value::Float(_))), "{observer} has no {field}: {text}");
                }
            }
            let Some(Value::Map(seen)) = r.get("by_reference") else {
                panic!("a row has no by_reference: {text}");
            };
            for field in ["paired", "refined"] {
                assert!(matches!(seen.get(field), Some(Value::Float(_))), "by_reference has no {field}: {text}");
            }
        }
    }
    let Some(Value::List(control)) = m.get("control") else {
        panic!("no control: {text}");
    };
    assert_eq!(control.len(), 2, "a control per beta: {text}");
    for c in control.iter() {
        let Value::Map(c) = c else {
            panic!("a control entry is {c:?}");
        };
        // A recovery of the rotation is a leak whether or not the observer
        // recovered the permutation, so each control carries the rotation's
        // figure beside the permutation's.
        for field in ["found", "own", "floor", "rotated", "rotated_own"] {
            assert!(matches!(c.get(field), Some(Value::Float(_))), "a control has no {field}: {text}");
        }
        for field in ["recoverable", "passed", "rotation_recovered"] {
            assert!(matches!(c.get(field), Some(Value::Bool(_))), "a control has no {field}: {text}");
        }
    }
    assert!(matches!(m.get("cosine_degrades"), Some(Value::Bool(_))), "{text}");
    // Each control line names what the observer found under the rotation,
    // so a reader never sets a recovery aside as bounding nothing, and the
    // binary prints the library's lines, whose verdicts dcpe's own tests
    // hold.
    let stdout = String::from_utf8_lossy(&o.stdout).into_owned();
    let lines: Vec<&str> = stdout.lines().filter(|l| l.starts_with("control at beta")).collect();
    assert_eq!(lines.len(), 2, "{stdout}");
    for line in lines {
        assert!(
            line.contains("under the rotation it found"),
            "a control line does not say what the observer found under the rotation: {line}"
        );
    }
    let printed: Vec<&str> = stdout.lines().skip_while(|l| !l.starts_with("control at beta")).collect();
    assert_eq!(printed.len(), control.len() + 1, "the closing line is missing: {stdout}");
    assert!(
        printed.last().is_some_and(|l| l.contains("recovered the permutation at no beta")),
        "the stand-in's run does not say the observer passed nowhere: {stdout}"
    );

    // A refusal writes nothing and says why.
    for (flag, value) in [("--betas", "-1"), ("--keys", "shuffle")] {
        let o = Command::new(env!("CARGO_BIN_EXE_encrecall"))
            .args(["--dataset", "lowrank:1000:16:3:4", "--queries", "20", "--k", "10", flag, value])
            .output()
            .expect("encrecall runs");
        assert_eq!(o.status.code(), Some(2), "{flag} {value}");
        assert!(String::from_utf8_lossy(&o.stderr).contains(flag), "{flag} {value}");
    }
}

#[test]
fn the_binary_says_how_many_starts_each_refinement_searched() {
    // A search of one start is never cut, so its figure is what the
    // refinement run to the end finds; in a search of more, a start that
    // lines up only after a cut may be dropped. The run says which, so a
    // reader of a real corpus's figures need not take it on trust. The
    // stand-in's axes have no mean or third moment to read a sign from, so
    // both of its refinements search all 16 starts.
    let dir = std::env::temp_dir().join(format!("encrecall-starts-{}", std::process::id()));
    std::fs::create_dir_all(&dir).expect("a scratch directory");
    let out = dir.join("encrecall.json");
    let o = Command::new(env!("CARGO_BIN_EXE_encrecall"))
        .args([
            "--dataset",
            "lowrank:1000:16:3:4",
            "--queries",
            "20",
            "--k",
            "10",
            "--betas",
            "0",
            "--keys",
            "rotation",
            "--known-pairs",
            "32",
            "--json",
            out.to_str().expect("utf-8 path"),
        ])
        .output()
        .expect("encrecall runs");
    let stderr = String::from_utf8_lossy(&o.stderr).into_owned();
    assert_eq!(o.status.code(), Some(0), "{stderr}");
    let text = std::fs::read_to_string(&out).expect("the document was written");
    let _ = std::fs::remove_dir_all(&dir);
    let Value::Map(m) = from_json(&text).expect("the document parses") else {
        panic!("not an object: {text}");
    };
    let Some(Value::List(keys)) = m.get("keys") else {
        panic!("no keys: {text}");
    };
    let Some(Value::Map(key)) = keys.first() else {
        panic!("no key arm: {text}");
    };
    let Some(Value::List(rows)) = key.get("betas") else {
        panic!("no betas: {text}");
    };
    assert_eq!(rows.len(), 1, "{text}");
    let Value::Map(r) = &rows[0] else {
        panic!("a row is {:?}", rows[0]);
    };
    assert_eq!(r.get("starts"), Some(&Value::Int(16)), "a row has no starts, or the wrong count: {text}");
    let Some(Value::Map(seen)) = r.get("by_reference") else {
        panic!("a row has no by_reference: {text}");
    };
    assert_eq!(
        seen.get("starts"),
        Some(&Value::Int(16)),
        "by_reference has no starts, or the wrong count: {text}"
    );
    // The table prints both counts, each under its own heading.
    let stdout = String::from_utf8_lossy(&o.stdout).into_owned();
    let header = stdout.lines().find(|l| l.starts_with("beta")).expect("the table has a header");
    let headings: Vec<&str> = header.split_whitespace().collect();
    let row = stdout.lines().find(|l| l.starts_with("0 ")).expect("the table has the beta 0 row");
    let cells: Vec<&str> = row.split_whitespace().collect();
    for heading in ["starts", "ref_starts"] {
        let at = headings.iter().position(|h| *h == heading).unwrap_or_else(|| panic!("no {heading}: {stdout}"));
        assert_eq!(cells.get(at), Some(&"16"), "{heading} is not 16 in the table: {stdout}");
    }
}
