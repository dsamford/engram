#![allow(non_snake_case)]
//! Sealed segments on the tier — the placement rule and the isolation gate.

use engram_crypto::{Sealer, Secret, StreamId, derive_dek};
use engram_key::Realm;
use engram_objstore::{
    FaultPlan, FaultTier, FetchError, MemoryTier, ObjectName, ObjectTier, Placement, PolicyRefused,
    SealedObject, SegmentKind, StoreRefused, TierError, TierPolicy,
    seal::{fetch_sealed, store_sealed},
};
use engram_runtime::{Runtime, SimRuntime};

fn run_async<F: std::future::Future<Output = ()> + 'static>(seed: u64, f: F) {
    let rt = SimRuntime::new(seed);
    rt.spawn(f);
    rt.run(10_000_000).expect("completes");
}

const MASTER: [u8; 32] = [0x5A; 32];

fn policy() -> TierPolicy {
    TierPolicy::new(Placement::Tier1, Placement::Tier0Pinned).expect("valid policy")
}

/// The segment every test without a reason to name another stores and fetches.
const SEG: SealedObject = SealedObject::Segment { seq: 7 };

fn contains(haystack: &[u8], needle: &[u8]) -> bool {
    !needle.is_empty() && haystack.windows(needle.len()).any(|w| w == needle)
}

// ─── The round trip ─────────────────────────────────────────────────────────

#[test]
fn a_sealed_segment_round_trips_through_the_tier() {
    run_async(1, async {
        let tier = MemoryTier::new();
        let dek = derive_dek(&MASTER, Realm(3));
        let mut sealer = Sealer::new(derive_dek(&MASTER, Realm(3)), StreamId(0));
        let plain = Secret::new(b"segment payload".to_vec());

        let name = store_sealed(&tier, &policy(), SegmentKind::Plain, SEG, &mut sealer, &plain)
            .await
            .expect("store");
        let back = fetch_sealed(&tier, &dek, &name, SEG).await.expect("fetch");
        assert_eq!(back.expose(), b"segment payload");
    });
}

#[test]
fn a_flipped_byte_is_CORRUPT_and_the_bytes_are_withheld() {
    run_async(2, async {
        let tier = MemoryTier::new();
        let dek = derive_dek(&MASTER, Realm(3));
        let mut sealer = Sealer::new(derive_dek(&MASTER, Realm(3)), StreamId(0));
        let name = store_sealed(
            &tier,
            &policy(),
            SegmentKind::Plain,
            SEG,
            &mut sealer,
            &Secret::new(b"payload".to_vec()),
        )
        .await
        .expect("store");

        let plan = FaultPlan {
            flip_byte: 255,
            ..FaultPlan::none()
        };
        let flaky = FaultTier::new(tier, plan, 11);
        match fetch_sealed(&flaky, &dek, &name, SEG).await {
            Err(FetchError::Tier(TierError::Corrupt { .. })) => {}
            other => panic!("expected corrupt, got {other:?}"),
        }
    });
}

#[test]
fn the_wrong_realms_key_cannot_open_a_fetched_segment() {
    run_async(3, async {
        let tier = MemoryTier::new();
        let mut sealer_a = Sealer::new(derive_dek(&MASTER, Realm(1)), StreamId(0));
        let name = store_sealed(
            &tier,
            &policy(),
            SegmentKind::Plain,
            SEG,
            &mut sealer_a,
            &Secret::new(b"tenant A's rows".to_vec()),
        )
        .await
        .expect("store");

        let own = fetch_sealed(&tier, &derive_dek(&MASTER, Realm(1)), &name, SEG).await;
        assert!(own.is_ok(), "the control: under its own realm's key");
        let dek_b = derive_dek(&MASTER, Realm(2));
        match fetch_sealed(&tier, &dek_b, &name, SEG).await {
            Err(FetchError::Sealed(_)) => {}
            other => panic!("expected the sealed refusal, got {other:?}"),
        }
    });
}

// ─── What an object is (remediation plan L7) ────────────────────────────────

/// Store `plain` sealed as `what` under realm 3's key, and return its name.
async fn stored_as(tier: &MemoryTier, sealer: &mut Sealer, what: SealedObject, plain: &[u8]) -> ObjectName {
    store_sealed(tier, &policy(), SegmentKind::Plain, what, sealer, &Secret::new(plain.to_vec()))
        .await
        .expect("store")
}

/// Two blobs' chunks of one length, sealed under one realm's key: the names
/// differ, but nothing in either envelope said which blob it was, so a
/// reference to blob A's chunk pointed at blob B's name fetched clean,
/// verified its content name, and opened B's bytes as A's.
#[test]
fn a_chunk_from_another_blob_of_the_same_length_refuses() {
    run_async(7, async {
        let tier = MemoryTier::new();
        let dek = derive_dek(&MASTER, Realm(3));
        let mut sealer = Sealer::new(derive_dek(&MASTER, Realm(3)), StreamId(0));
        let (blob_a, blob_b) = ([0xA1; 32], [0xB2; 32]);
        let a = SealedObject::Chunk { blob: blob_a, index: 0 };
        let b = SealedObject::Chunk { blob: blob_b, index: 0 };
        let _name_a = stored_as(&tier, &mut sealer, a, b"chunk 0 of blob A").await;
        let name_b = stored_as(&tier, &mut sealer, b, b"chunk 0 of blob B").await;
        // The control: B's chunk fetched as itself opens.
        assert_eq!(
            fetch_sealed(&tier, &dek, &name_b, b).await.expect("b as b").expose(),
            b"chunk 0 of blob B"
        );
        match fetch_sealed(&tier, &dek, &name_b, a).await {
            Err(FetchError::Sealed(_)) => {}
            Ok(back) => panic!(
                "blob B's chunk, fetched as blob A's, opened: {:?}",
                String::from_utf8_lossy(back.expose())
            ),
            Err(other) => panic!("expected the sealed refusal, got {other:?}"),
        }
    });
}

/// A blob's chunk fetched for another index of the same blob refuses: the
/// index is bound as well as the blob.
#[test]
fn a_chunk_moved_to_another_index_refuses() {
    run_async(8, async {
        let tier = MemoryTier::new();
        let dek = derive_dek(&MASTER, Realm(3));
        let mut sealer = Sealer::new(derive_dek(&MASTER, Realm(3)), StreamId(0));
        let blob = [0xC3; 32];
        let at = |index| SealedObject::Chunk { blob, index };
        let _first = stored_as(&tier, &mut sealer, at(0), b"the first chunk").await;
        let second = stored_as(&tier, &mut sealer, at(1), b"the next chunk!").await;
        assert_eq!(fetch_sealed(&tier, &dek, &second, at(1)).await.expect("its own index").expose(), b"the next chunk!");
        for wrong in [at(0), at(2), SealedObject::Segment { seq: 1 }] {
            match fetch_sealed(&tier, &dek, &second, wrong).await {
                Err(FetchError::Sealed(_)) => {}
                other => panic!("chunk 1 fetched as {wrong:?}: expected the sealed refusal, got {other:?}"),
            }
        }
    });
}

/// One realm's segments are not interchangeable: a segment fetched as another
/// sequence refuses.
#[test]
fn a_segment_fetched_as_another_segment_refuses() {
    run_async(9, async {
        let tier = MemoryTier::new();
        let dek = derive_dek(&MASTER, Realm(3));
        let mut sealer = Sealer::new(derive_dek(&MASTER, Realm(3)), StreamId(0));
        let seg = |seq| SealedObject::Segment { seq };
        let name = stored_as(&tier, &mut sealer, seg(41), b"segment 41").await;
        assert!(fetch_sealed(&tier, &dek, &name, seg(41)).await.is_ok(), "the control");
        assert!(
            matches!(fetch_sealed(&tier, &dek, &name, seg(42)).await, Err(FetchError::Sealed(_))),
            "segment 41 opened as segment 42"
        );
    });
}

// ─── The placement rule ─────────────────────────────────────────────────────

#[test]
fn a_policy_routing_vectors_to_tier_1_REFUSES_TO_EXIST() {
    // The boot-refusing gate: the config is invalid, so there is no window
    // where a running system holds it.
    assert_eq!(
        TierPolicy::new(Placement::Tier1, Placement::Tier1).unwrap_err(),
        PolicyRefused::VectorsOnTier1
    );
}

#[test]
fn a_vector_segment_handed_to_the_uploader_is_refused_BEFORE_any_byte_moves() {
    run_async(4, async {
        let tier = MemoryTier::new();
        let mut sealer = Sealer::new(derive_dek(&MASTER, Realm(1)), StreamId(0));
        match store_sealed(
            &tier,
            &policy(),
            SegmentKind::Vector,
            SEG,
            &mut sealer,
            &Secret::new(b"vectors".to_vec()),
        )
        .await
        {
            Err(StoreRefused::PinnedToTier0) => {}
            other => panic!("expected the pin refusal, got {other:?}"),
        }
        assert_eq!(tier.object_count(), 0, "nothing was uploaded");
        assert_eq!(
            sealer.sealed_count(),
            0,
            "and no nonce was spent on a refused store"
        );
    });
}

// ─── The crash point ────────────────────────────────────────────────────────

#[test]
fn a_crash_between_seal_and_put_loses_the_upload_not_a_reference() {
    // The order is seal → name → CRASH WINDOW → put. A crash here loses an
    // upload nothing referenced (recovery re-uploads idempotently by content
    // name); the reverse order would publish a name the bucket cannot serve.
    let tier = MemoryTier::new();
    let t = tier.clone();
    let crashed = engram_observe::with_crash_at("objstore.between_seal_and_put", move || {
        run_async(5, async move {
            let mut sealer = Sealer::new(derive_dek(&MASTER, Realm(1)), StreamId(0));
            let _ = store_sealed(
                &t,
                &policy(),
                SegmentKind::Plain,
                SEG,
                &mut sealer,
                &Secret::new(b"doomed".to_vec()),
            )
            .await;
            panic!("unreachable: the crash point fires first");
        });
    });
    assert!(crashed.is_err(), "the armed crash point must fire");
    assert_eq!(
        tier.object_count(),
        0,
        "the crash lost the UPLOAD — the bucket holds nothing"
    );
}

// ─── The isolation kill-test (M5.5's kill criterion) ────────────────────────

#[test]
fn the_tier_holds_zero_plaintext_bytes_of_any_tenant() {
    // Tenant B's marker, stored through the protected path; then the tier's
    // ENTIRE byte surface is scanned. Zero hits required.
    run_async(6, async {
        let marker = b"TENANT-B-MARKER-7f3a9c";
        let tier = MemoryTier::new();
        let mut sealer_b = Sealer::new(derive_dek(&MASTER, Realm(2)), StreamId(0));
        store_sealed(
            &tier,
            &policy(),
            SegmentKind::Plain,
            SEG,
            &mut sealer_b,
            &Secret::new(marker.to_vec()),
        )
        .await
        .expect("store");

        assert!(
            !contains(&tier.all_bytes(), marker),
            "tenant B's plaintext marker is readable in the bucket"
        );

        // THE MANDATORY VIOLATING CONTROL: the same marker stored PLAIN must
        // be found, or the scanner is dead and the zero above is unmeasured.
        tier.put(&ObjectName::Segment { hash: [0xEE; 32] }, marker.to_vec())
            .await
            .expect("the violating put");
        assert!(
            contains(&tier.all_bytes(), marker),
            "the scanner cannot find a PLAIN marker — the zero above proved nothing"
        );
    });
}
