//! G2 integration: the canister inside PocketIC — collections, KM
//! signatures, per-collection resolvers, timer transitions, certified state
//! (docs/build-plan.md G2).
//!
//! Needs the release wasm and a pocket-ic server binary; driven by
//! scripts/test-canister.sh, hence the #[ignore] markers.

mod common;

use candid::Encode;
use common::*;
use conditional_funding::api::{CreateArg, ReleasedArg};
use conditional_funding::auth;
use conditional_funding_logic as logic;
use serde_bytes::ByteBuf;

#[test]
#[ignore = "needs pocket-ic; run scripts/test-canister.sh"]
fn create_released_and_certificates() {
    let (pic, canister) = setup();
    let km = wallet(1);

    let created = create_collection(&pic, canister, &km, 1, DURATION).unwrap();
    let collection = fetch_collection(&pic, canister, &created.collection_id);
    let record = collection_state(&collection);
    assert_eq!(record.state, conditional_funding::StateView::Funding);
    assert_eq!(record.km.as_slice(), km.address.as_slice());
    assert_eq!((record.goal, record.duration), (GOAL, DURATION));
    // The collection snapshots the testnet profile at birth.
    assert_eq!(record.voting_period, VOTING_PERIOD);
    assert_eq!(record.approval_threshold, 5_000);
    assert_eq!(record.quorum_weight, 100_000);
    assert_eq!(record.resolver.len(), 32, "derived resolver is a pubkey");
    verify_certified_collection(&pic, canister, &collection);

    released(&pic, canister, &created.collection_id, &km).unwrap();
    let collection = fetch_collection(&pic, canister, &created.collection_id);
    assert!(matches!(
        collection_state(&collection).state,
        conditional_funding::StateView::Voting { .. }
    ));
    verify_certified_collection(&pic, canister, &collection);
    // Replay of the same released changes nothing and reports the state.
    let error = released(&pic, canister, &created.collection_id, &km).unwrap_err();
    assert_eq!(error, "invalid transition");

    let (ids,): (Vec<ByteBuf>,) = query(
        &pic,
        canister,
        "list_collections",
        Encode!(&CHAIN.to_string(), &ByteBuf::from(km.address.clone())).unwrap(),
    );
    assert_eq!(ids, vec![ByteBuf::from(created.collection_id)]);

    let (version,): (u32,) = query(&pic, canister, "get_logic_version", Encode!().unwrap());
    assert_eq!(version, logic::LOGIC_VERSION);
}

#[test]
#[ignore = "needs pocket-ic; run scripts/test-canister.sh"]
fn resolvers_are_per_collection_and_stable() {
    let (pic, canister) = setup();
    let km = wallet(1);

    let a = create_collection(&pic, canister, &km, 1, DURATION).unwrap();
    let b = create_collection(&pic, canister, &km, 2, DURATION).unwrap();
    assert_ne!(a.collection_id, b.collection_id);

    let resolver_a = collection_state(&fetch_collection(&pic, canister, &a.collection_id)).resolver;
    let resolver_b = collection_state(&fetch_collection(&pic, canister, &b.collection_id)).resolver;
    assert_eq!(resolver_a.len(), 32);
    assert_eq!(resolver_b.len(), 32);
    // Distinct collections, distinct keys: a verdict signature can never
    // cross collections (game-spec §2).
    assert_ne!(resolver_a, resolver_b);

    // Stable across rereads.
    let again = collection_state(&fetch_collection(&pic, canister, &a.collection_id)).resolver;
    assert_eq!(resolver_a, again);
}

#[test]
#[ignore = "needs pocket-ic; run scripts/test-canister.sh"]
fn creation_validation_and_duplicates() {
    let (pic, canister) = setup();
    let km = wallet(1);

    create_collection(&pic, canister, &km, 1, DURATION).unwrap();
    let error = create_collection(&pic, canister, &km, 1, DURATION).unwrap_err();
    assert_eq!(error, "collection already exists");

    let error = create_collection(&pic, canister, &km, 2, logic::MIN_DURATION - 1).unwrap_err();
    assert_eq!(error, "duration out of range");
    let error = create_collection(&pic, canister, &km, 2, logic::MAX_DURATION + 1).unwrap_err();
    assert_eq!(error, "duration out of range");
}

#[test]
#[ignore = "needs pocket-ic; run scripts/test-canister.sh"]
fn foreign_signatures_are_rejected() {
    let (pic, canister) = setup();
    let km = wallet(1);
    let stranger = wallet(3);

    // Creation signed by someone who is not the declared km.
    let collection_id = auth::derive_collection_id(canister.as_slice(), &km.address, 1).unwrap();
    let message = auth::collection_message(
        CHAIN,
        canister.as_slice(),
        &collection_id,
        auth::ACTION_CREATE,
        &auth::create_payload(GOAL, DURATION),
    );
    let arg = CreateArg {
        chain: CHAIN.to_string(),
        km: ByteBuf::from(km.address.clone()),
        km_nonce: 1,
        goal: GOAL,
        duration: DURATION,
        signature: ByteBuf::from(sign(&stranger, &message)),
    };
    let (result,): (Result<ByteBuf, String>,) =
        update(&pic, canister, "create_collection", Encode!(&arg).unwrap());
    assert_eq!(result.unwrap_err(), "bad signature");

    // A relayer bumps the goal after the km signed: the payload is bound.
    let arg = CreateArg {
        chain: CHAIN.to_string(),
        km: ByteBuf::from(km.address.clone()),
        km_nonce: 1,
        goal: GOAL * 2,
        duration: DURATION,
        signature: ByteBuf::from(sign(&km, &message)),
    };
    let (result,): (Result<ByteBuf, String>,) =
        update(&pic, canister, "create_collection", Encode!(&arg).unwrap());
    assert_eq!(result.unwrap_err(), "bad signature");

    // Honest creations of two collections.
    let a = create_collection(&pic, canister, &km, 1, DURATION).unwrap();
    let b = create_collection(&pic, canister, &km, 2, DURATION).unwrap();

    // A stranger's key is not the km.
    let error = released(&pic, canister, &a.collection_id, &stranger).unwrap_err();
    assert_eq!(error, "bad signature");

    // A signature for collection B does not release collection A.
    let message = auth::collection_message(
        CHAIN,
        canister.as_slice(),
        &b.collection_id,
        auth::ACTION_RELEASED,
        &[],
    );
    let arg = ReleasedArg {
        chain: CHAIN.to_string(),
        collection_id: ByteBuf::from(a.collection_id.clone()),
        signature: ByteBuf::from(sign(&km, &message)),
    };
    let (result,): (Result<(), String>,) =
        update(&pic, canister, "released", Encode!(&arg).unwrap());
    assert_eq!(result.unwrap_err(), "bad signature");

    // A create signature does not release.
    let message = auth::collection_message(
        CHAIN,
        canister.as_slice(),
        &a.collection_id,
        auth::ACTION_CREATE,
        &auth::create_payload(GOAL, DURATION),
    );
    let arg = ReleasedArg {
        chain: CHAIN.to_string(),
        collection_id: ByteBuf::from(a.collection_id.clone()),
        signature: ByteBuf::from(sign(&km, &message)),
    };
    let (result,): (Result<(), String>,) =
        update(&pic, canister, "released", Encode!(&arg).unwrap());
    assert_eq!(result.unwrap_err(), "bad signature");

    // The state never moved.
    let collection = fetch_collection(&pic, canister, &a.collection_id);
    assert_eq!(
        collection_state(&collection).state,
        conditional_funding::StateView::Funding
    );
}

#[test]
#[ignore = "needs pocket-ic; run scripts/test-canister.sh"]
fn time_expires_collections_with_and_without_the_timer() {
    let (pic, canister) = setup();
    let km = wallet(1);

    // Collection A dies by the global timer alone.
    let a = create_collection(&pic, canister, &km, 1, DURATION).unwrap();
    // Collection B dies inside the rejected released (time first).
    let b = create_collection(&pic, canister, &km, 2, DURATION).unwrap();

    pic.advance_time(std::time::Duration::from_secs(DURATION + 90));
    pic.tick();
    pic.tick();

    let collection = fetch_collection(&pic, canister, &a.collection_id);
    assert_eq!(
        collection_state(&collection).state,
        conditional_funding::StateView::Decided {
            outcome: conditional_funding::OutcomeView::Refund
        }
    );

    let error = released(&pic, canister, &b.collection_id, &km).unwrap_err();
    assert_eq!(error, "invalid transition");
    let collection = fetch_collection(&pic, canister, &b.collection_id);
    assert_eq!(
        collection_state(&collection).state,
        conditional_funding::StateView::Decided {
            outcome: conditional_funding::OutcomeView::Refund
        }
    );
}

#[test]
#[ignore = "needs pocket-ic; run scripts/test-canister.sh"]
fn empty_voting_refunds_by_timer() {
    let (pic, canister) = setup();
    let km = wallet(1);

    let created = create_collection(&pic, canister, &km, 1, DURATION).unwrap();
    released(&pic, canister, &created.collection_id, &km).unwrap();

    pic.advance_time(std::time::Duration::from_secs(VOTING_PERIOD + 90));
    pic.tick();
    pic.tick();

    let collection = fetch_collection(&pic, canister, &created.collection_id);
    assert_eq!(
        collection_state(&collection).state,
        conditional_funding::StateView::Decided {
            outcome: conditional_funding::OutcomeView::Refund
        }
    );
}
