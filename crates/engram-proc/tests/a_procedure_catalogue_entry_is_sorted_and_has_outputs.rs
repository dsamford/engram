//! The catalogue's four invariants, each of which something else assumes.
//!
//! `lookup` is a binary search, so SORTEDNESS is a correctness precondition
//! rather than a tidiness preference: an entry in the wrong place is not found
//! at all, and the symptom is "the procedure I just added says it is
//! unsupported" — a long way from the cause.
//!
//! The other three are assumed by the interpreter: a non-empty `outputs` is
//! what a `YIELD`-less call returns, optional-arguments-last is what makes an
//! arity check a range test, and a lower-cased `name` is what the parser hands
//! to `lookup`.

use engram_proc::{ALGO_PROPERTY_KEYS, CATALOG, ProcMode, ProcType, PropertyReads, Scope, lookup, names};

#[test]
fn the_catalogue_is_sorted_by_name() {
    for w in CATALOG.windows(2) {
        assert!(
            w[0].name < w[1].name,
            "catalogue out of order: `{}` must come after `{}`. `lookup` binary-searches, \
             so an entry in the wrong place is simply not found.",
            w[0].name,
            w[1].name,
        );
    }
}

/// Neo4j's VOID procedures: called for their effect, declaring no columns
/// there either, so producing nothing IS their behaviour. Named one by one,
/// so a column-less entry cannot slip in by accident.
const VOID: &[(&str, ProcMode)] = &[
    ("db.awaitindex", ProcMode::Read),
    ("db.create.setnodevectorproperty", ProcMode::Write),
    ("db.create.setrelationshipvectorproperty", ProcMode::Write),
];

#[test]
fn every_procedure_declares_at_least_one_output_column() {
    for s in CATALOG {
        if let Some((_, mode)) = VOID.iter().find(|(name, _)| *name == s.name) {
            assert!(
                s.outputs.is_empty() && s.mode == *mode,
                "`{}` is listed as VOID: it declares no columns, and its mode is {mode:?}",
                s.name
            );
            continue;
        }
        assert!(
            !s.outputs.is_empty(),
            "`{}` declares no output columns. A YIELD-less call of it would produce \
             nothing, which is the behaviour the catalogue exists to end.",
            s.name,
        );
    }
}

#[test]
fn optional_arguments_come_last() {
    for s in CATALOG {
        let mut seen_optional = false;
        for arg in s.args {
            if arg.optional {
                seen_optional = true;
            } else {
                assert!(
                    !seen_optional,
                    "`{}` declares the required argument `{}` after an optional one, \
                     which makes its arity ambiguous.",
                    s.name, arg.name,
                );
            }
        }
    }
}

#[test]
fn every_name_is_the_lower_cased_spelling_the_parser_produces() {
    for s in CATALOG {
        assert_eq!(
            s.name,
            s.name.to_lowercase(),
            "`{}` is not lower-cased; the parser lower-cases every procedure name \
             before it reaches `lookup`, so this entry could never be found.",
            s.name,
        );
        assert_eq!(
            s.name,
            s.display.to_lowercase(),
            "`{}` and `{}` are not the same name in two spellings.",
            s.name,
            s.display,
        );
    }
}

#[test]
fn every_catalogued_name_is_findable() {
    for name in names() {
        assert!(
            lookup(name).is_some(),
            "`{name}` is in the catalogue but `lookup` cannot find it.",
        );
    }
}

// ─── The negatives ─────────────────────────────────────────────────────────

#[test]
fn an_uncatalogued_name_is_not_found_and_is_not_read_only() {
    assert!(lookup("db.nosuchprocedure").is_none());
    // Fail closed. An unknown procedure is refused at run time regardless, and
    // calling it read-only in the meantime would admit it to a read
    // transaction on the strength of nothing at all.
    assert!(
        !engram_proc::is_read_only("db.nosuchprocedure"),
        "an unknown procedure must not be classified read-only",
    );
}

#[test]
fn a_write_procedure_is_not_classified_read_only() {
    let sig = lookup("engram.checkpoint").expect("engram.checkpoint is catalogued");
    assert_eq!(sig.mode, ProcMode::Write);
    assert!(
        !engram_proc::is_read_only("engram.checkpoint"),
        "engram.checkpoint mutates and must not be classified read-only",
    );
}

/// Who may call a procedure is decided by its scope (remediation plan H3,
/// M16): a server-scoped one needs the server administrator's role, and a
/// tenant's session is refused it. The checkpoint seals, spills and syncs the
/// store every tenant shares, and reports its counts, so it is one; every
/// other procedure reads or writes the session's own graph. A new procedure
/// that acts on the whole store must be added here as it is declared.
#[test]
fn the_store_wide_procedures_are_server_scoped_and_no_other_is() {
    let server: Vec<&str> = CATALOG.iter().filter(|s| s.scope == Scope::Server).map(|s| s.name).collect();
    // The snapshot pins hold the store's retirement watermark down, and that
    // watermark is every tenant's: a pin keeps every graph's old versions.
    assert_eq!(
        server,
        ["engram.checkpoint", "engram.snapshot.list", "engram.snapshot.pin", "engram.snapshot.release"]
    );
}

/// What a call reads of the graph's properties by name is declared on every
/// entry (remediation plan M10), so a session that may not read some of them
/// can be held to it. The engine refuses an undeclared procedure to every
/// session held to a scope; this refuses to let one into the catalogue.
#[test]
fn every_procedure_declares_the_properties_it_reads() {
    for s in CATALOG {
        assert_ne!(
            s.properties,
            PropertyReads::Undeclared,
            "`{}` declares nothing of the properties it reads by name, so a session that may not \
             read some of them cannot be held to it; declare what its call names",
            s.name,
        );
        // An index is named by a string argument that the call declares.
        if let PropertyReads::IndexArg(i) = s.properties {
            let arg = s.args.get(i).unwrap_or_else(|| panic!("`{}` reads an index named by argument {i}, which it lacks", s.name));
            assert_eq!(arg.ty, ProcType::Str, "`{}`: the index is named by `{}`", s.name, arg.name);
        }
        // A property is named by a string argument that the call declares.
        if let PropertyReads::PropertyArg(i) = s.properties {
            let arg = s.args.get(i).unwrap_or_else(|| panic!("`{}` reads a property named by argument {i}, which it lacks", s.name));
            assert_eq!(arg.ty, ProcType::Str, "`{}`: the property is named by `{}`", s.name, arg.name);
        }
        // A configuration is a map argument.
        if let PropertyReads::ConfigKeys(keys) = s.properties {
            assert!(!keys.is_empty(), "`{}` names properties under no configuration key", s.name);
            assert!(
                s.args.iter().any(|a| a.ty == ProcType::Map),
                "`{}` reads properties its configuration names, and takes no configuration",
                s.name
            );
        }
    }
    // Every algorithm reads the two keys its configuration names properties
    // by — the parser accepts both for each of them.
    for s in CATALOG.iter().filter(|s| s.name.starts_with("engram.algo.")) {
        match s.properties {
            PropertyReads::ConfigKeys(keys) => assert_eq!(keys, ALGO_PROPERTY_KEYS, "`{}`", s.name),
            PropertyReads::NoProperty | PropertyReads::CachedResult => {}
            other => panic!("`{}` is an algorithm procedure declaring {other:?}", s.name),
        }
    }
    // The data procedures read through their index.
    for name in [
        "db.index.fulltext.querynodes",
        "db.index.fulltext.queryrelationships",
        "db.index.vector.querynodes",
        "db.index.vector.queryrelationships",
        "engram.fulltext.search",
        "engram.sparse.search",
        "engram.vector.search",
    ] {
        assert_eq!(lookup(name).map(|s| s.properties), Some(PropertyReads::IndexArg(0)), "{name}");
    }
    // The one that lists property names, and the one that serves a result
    // another statement computed.
    assert_eq!(lookup("db.propertykeys").map(|s| s.properties), Some(PropertyReads::PropertyNames));
    assert_eq!(lookup("engram.algo.result.stream").map(|s| s.properties), Some(PropertyReads::CachedResult));
    // The listing answers each cached result by what it was computed from,
    // so it declares that, not that it reads no property.
    assert_eq!(lookup("engram.algo.result.list").map(|s| s.properties), Some(PropertyReads::CachedResult));
    // The one that reads what no declaration can follow — every property's
    // change — fails closed for a session held to a scope.
    assert_eq!(lookup("db.cdc.query").map(|s| s.properties), Some(PropertyReads::WholeGraph));
    // So does the check of a graph's constraint markers, which reads every
    // member of every constrained label and the properties each constraint
    // names (ledger L-2245).
    assert_eq!(lookup("engram.constraints.check").map(|s| s.properties), Some(PropertyReads::WholeGraph));
    // The exports read every property of what they return, and hold each
    // entity to the scope as `MATCH` holds it, so a scoped session exports
    // what it reads rather than being refused.
    for name in ["engram.export.file", "engram.export.nodes", "engram.export.relationships"] {
        assert_eq!(lookup(name).map(|s| s.properties), Some(PropertyReads::AsReturned), "{name}");
    }
    // And none but them: an entry declaring it is let past the refusal of
    // procedures to a session that sees only some rows, on its word that its
    // body holds each entity to the scope — which only the exports' does, and
    // that of the three that tell of the schema.
    let held: Vec<&str> = CATALOG.iter().filter(|s| s.properties == PropertyReads::AsReturned).map(|s| s.name).collect();
    assert_eq!(
        held,
        [
            "db.schema.nodetypeproperties",
            "db.schema.reltypeproperties",
            "db.schema.visualization",
            "engram.export.file",
            "engram.export.nodes",
            "engram.export.relationships"
        ]
    );
    // The one that runs a statement text holds it as that statement, and the
    // text is a string argument it declares.
    assert_eq!(lookup("engram.snapshot.run").map(|s| s.properties), Some(PropertyReads::InnerStatement(1)));
    for s in CATALOG {
        if let PropertyReads::InnerStatement(i) = s.properties {
            let arg = s.args.get(i).unwrap_or_else(|| panic!("`{}` runs a statement named by argument {i}, which it lacks", s.name));
            assert_eq!(arg.ty, ProcType::Str, "`{}`: the statement is `{}`", s.name, arg.name);
        }
    }
    assert_eq!(lookup("engram.search.hybrid").map(|s| s.properties), Some(PropertyReads::NamedIndexes));
    assert_eq!(lookup("engram.stats.property").map(|s| s.properties), Some(PropertyReads::PropertyArg(1)));
}

#[test]
fn a_prefix_of_a_catalogued_name_is_not_itself_catalogued() {
    // The classification this replaced was a PREFIX match: anything starting
    // `db.index.` counted as read-only, implemented or not. Pin that prefixes
    // no longer resolve, so a future `db.index.fulltext.createNodeIndex` is
    // classified by its own entry rather than by its ancestors' spelling.
    assert!(lookup("db.index").is_none());
    assert!(lookup("db.index.fulltext").is_none());
    assert!(!engram_proc::is_read_only(
        "db.index.fulltext.createnodeindex"
    ));
}

#[test]
fn arity_is_a_range_when_an_argument_is_optional() {
    let await_ = lookup("db.awaitindexes").expect("db.awaitIndexes is catalogued");
    assert_eq!(await_.required_args(), 0);
    assert!(await_.accepts_arity(0));
    assert!(await_.accepts_arity(1));
    assert!(!await_.accepts_arity(2));

    let vector = lookup("db.index.vector.querynodes").expect("catalogued");
    assert_eq!(vector.required_args(), 3);
    assert!(!vector.accepts_arity(2));
    assert!(vector.accepts_arity(3));
    assert!(!vector.accepts_arity(4));

    // Neo4j's third, optional `options` argument: `{skip, limit}`.
    let fulltext = lookup("db.index.fulltext.querynodes").expect("catalogued");
    assert_eq!(fulltext.required_args(), 2);
    assert!(!fulltext.accepts_arity(1));
    assert!(fulltext.accepts_arity(2));
    assert!(fulltext.accepts_arity(3));
    assert!(!fulltext.accepts_arity(4));
}

#[test]
fn a_yield_field_the_procedure_does_not_declare_is_not_accepted() {
    let sig = lookup("db.labels").expect("db.labels is catalogued");
    assert!(sig.yields("label"));
    assert!(!sig.yields("labels"));
    assert!(!sig.yields("node"));
    assert_eq!(sig.output_list(), "label");
}

#[test]
fn the_two_fixed_signature_procedures_still_yield_node_and_score() {
    // These two are bound by production call sites. If this test ever needs
    // changing, the change is a break for every one of them.
    for name in ["db.index.vector.querynodes", "db.index.fulltext.querynodes"] {
        let sig = lookup(name).expect("catalogued");
        assert_eq!(
            sig.output_list(),
            "node, score",
            "`{name}` has a fixed two-column signature that production call sites depend on",
        );
    }
}
