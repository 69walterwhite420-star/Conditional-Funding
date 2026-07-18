//! G2 integration: the canister inside PocketIC — collections, recipient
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
    let recipient = wallet(1);

    let created = create_collection(&pic, canister, &recipient, 1, DURATION).unwrap();
    let collection = fetch_collection(&pic, canister, &created.collection_id);
    let record = collection_state(&collection);
    assert_eq!(record.state, conditional_funding::StateView::Funding);
    assert_eq!(record.recipient.as_slice(), recipient.address.as_slice());
    assert_eq!((record.goal, record.duration), (GOAL, DURATION));
    // The collection snapshots the testnet profile at birth.
    assert_eq!(record.voting_period, VOTING_PERIOD);
    assert_eq!(record.approval_threshold, 5_000);
    assert_eq!(record.quorum_weight, 150_000);
    assert_eq!(record.resolver.len(), 32, "derived resolver is a pubkey");
    verify_certified_collection(&pic, canister, &collection);

    released(&pic, canister, &created.collection_id, &recipient).unwrap();
    let collection = fetch_collection(&pic, canister, &created.collection_id);
    assert!(matches!(
        collection_state(&collection).state,
        conditional_funding::StateView::Voting { .. }
    ));
    verify_certified_collection(&pic, canister, &collection);
    // Replay of the same released changes nothing and reports the state.
    let error = released(&pic, canister, &created.collection_id, &recipient).unwrap_err();
    assert_eq!(error, "invalid transition");

    let (ids,): (Vec<ByteBuf>,) = query(
        &pic,
        canister,
        "list_collections",
        Encode!(&CHAIN.to_string(), &ByteBuf::from(recipient.address.clone())).unwrap(),
    );
    assert_eq!(ids, vec![ByteBuf::from(created.collection_id)]);

    let (version,): (u32,) = query(&pic, canister, "get_logic_version", Encode!().unwrap());
    assert_eq!(version, logic::LOGIC_VERSION);
}

#[test]
#[ignore = "needs pocket-ic; run scripts/test-canister.sh"]
fn resolvers_are_per_collection_and_stable() {
    let (pic, canister) = setup();
    let recipient = wallet(1);

    let a = create_collection(&pic, canister, &recipient, 1, DURATION).unwrap();
    let b = create_collection(&pic, canister, &recipient, 2, DURATION).unwrap();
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
    let recipient = wallet(1);

    create_collection(&pic, canister, &recipient, 1, DURATION).unwrap();
    let error = create_collection(&pic, canister, &recipient, 1, DURATION).unwrap_err();
    assert_eq!(error, "collection already exists");

    let error = create_collection(&pic, canister, &recipient, 2, logic::MIN_DURATION - 1).unwrap_err();
    assert_eq!(error, "duration out of range");
    let error = create_collection(&pic, canister, &recipient, 2, logic::MAX_DURATION + 1).unwrap_err();
    assert_eq!(error, "duration out of range");
}

#[test]
#[ignore = "needs pocket-ic; run scripts/test-canister.sh"]
fn foreign_signatures_are_rejected() {
    let (pic, canister) = setup();
    let recipient = wallet(1);
    let stranger = wallet(3);

    // Creation signed by someone who is not the declared recipient.
    let collection_id = auth::derive_collection_id(canister.as_slice(), &recipient.address, 1).unwrap();
    let message = auth::collection_message(
        CHAIN,
        &canister.to_text(),
        &collection_id,
        &auth::Action::Create {
            goal: GOAL,
            duration: DURATION,
        },
    );
    let arg = CreateArg {
        chain: CHAIN.to_string(),
        recipient: ByteBuf::from(recipient.address.clone()),
        recipient_nonce: 1,
        goal: GOAL,
        duration: DURATION,
        signature: ByteBuf::from(sign(&stranger, message.as_bytes())),
    };
    let (result,): (Result<ByteBuf, String>,) =
        update(&pic, canister, "create_collection", Encode!(&arg).unwrap());
    assert_eq!(result.unwrap_err(), "bad signature");

    // A relayer bumps the goal after the recipient signed: the payload is bound.
    let arg = CreateArg {
        chain: CHAIN.to_string(),
        recipient: ByteBuf::from(recipient.address.clone()),
        recipient_nonce: 1,
        goal: GOAL * 2,
        duration: DURATION,
        signature: ByteBuf::from(sign(&recipient, message.as_bytes())),
    };
    let (result,): (Result<ByteBuf, String>,) =
        update(&pic, canister, "create_collection", Encode!(&arg).unwrap());
    assert_eq!(result.unwrap_err(), "bad signature");

    // Honest creations of two collections.
    let a = create_collection(&pic, canister, &recipient, 1, DURATION).unwrap();
    let b = create_collection(&pic, canister, &recipient, 2, DURATION).unwrap();

    // A stranger's key is not the recipient.
    let error = released(&pic, canister, &a.collection_id, &stranger).unwrap_err();
    assert_eq!(error, "bad signature");

    // A signature for collection B does not release collection A.
    let message = auth::collection_message(
        CHAIN,
        &canister.to_text(),
        &b.collection_id,
        &auth::Action::Released,
    );
    let arg = ReleasedArg {
        chain: CHAIN.to_string(),
        collection_id: ByteBuf::from(a.collection_id.clone()),
        signature: ByteBuf::from(sign(&recipient, message.as_bytes())),
    };
    let (result,): (Result<(), String>,) =
        update(&pic, canister, "released", Encode!(&arg).unwrap());
    assert_eq!(result.unwrap_err(), "bad signature");

    // A create signature does not release.
    let message = auth::collection_message(
        CHAIN,
        &canister.to_text(),
        &a.collection_id,
        &auth::Action::Create {
            goal: GOAL,
            duration: DURATION,
        },
    );
    let arg = ReleasedArg {
        chain: CHAIN.to_string(),
        collection_id: ByteBuf::from(a.collection_id.clone()),
        signature: ByteBuf::from(sign(&recipient, message.as_bytes())),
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
    let recipient = wallet(1);

    // Collection A dies by the global timer alone.
    let a = create_collection(&pic, canister, &recipient, 1, DURATION).unwrap();
    // Collection B dies inside the rejected released (time first).
    let b = create_collection(&pic, canister, &recipient, 2, DURATION).unwrap();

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

    let error = released(&pic, canister, &b.collection_id, &recipient).unwrap_err();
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
    let recipient = wallet(1);

    let created = create_collection(&pic, canister, &recipient, 1, DURATION).unwrap();
    released(&pic, canister, &created.collection_id, &recipient).unwrap();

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

#[test]
#[ignore = "needs pocket-ic; run scripts/test-canister.sh"]
fn upgrade_preserves_state_and_rebuilds_timers() {
    let (pic, canister) = setup();
    let recipient = wallet(1);

    // Three collections in three states: A stays FUNDING and is released
    // after the upgrade; B sits in VOTING and must be tallied by a timer
    // whose due index only exists if post_upgrade rebuilt it; C stays
    // FUNDING and must expire the same way.
    let a = create_collection(&pic, canister, &recipient, 1, DURATION).unwrap();
    let b = create_collection(&pic, canister, &recipient, 2, DURATION).unwrap();
    let c = create_collection(&pic, canister, &recipient, 3, DURATION).unwrap();
    released(&pic, canister, &b.collection_id, &recipient).unwrap();

    let before_a = fetch_collection(&pic, canister, &a.collection_id).data;
    let before_b = fetch_collection(&pic, canister, &b.collection_id).data;
    let before_c = fetch_collection(&pic, canister, &c.collection_id).data;

    pic.upgrade_canister(canister, game_wasm(), candid::Encode!().unwrap(), None)
        .expect("upgrade");

    // The stored truth is untouched, and the certified tree was rebuilt:
    // a fresh certificate over the same bytes verifies against the root key.
    for (id, before) in [
        (&a.collection_id, &before_a),
        (&b.collection_id, &before_b),
        (&c.collection_id, &before_c),
    ] {
        let collection = fetch_collection(&pic, canister, id);
        assert_eq!(&collection.data, before, "record bytes survive upgrade");
        verify_certified_collection(&pic, canister, &collection);
    }

    // The machine keeps moving: a pre-upgrade collection accepts actions.
    released(&pic, canister, &a.collection_id, &recipient).unwrap();

    // And the rebuilt due index still fires: B tallies (empty vote →
    // refund), C expires, A tallies after its own voting window.
    pic.advance_time(std::time::Duration::from_secs(DURATION + 90));
    pic.tick();
    pic.tick();
    for id in [&a.collection_id, &b.collection_id, &c.collection_id] {
        let collection = fetch_collection(&pic, canister, id);
        assert_eq!(
            collection_state(&collection).state,
            conditional_funding::StateView::Decided {
                outcome: conditional_funding::OutcomeView::Refund
            }
        );
        verify_certified_collection(&pic, canister, &collection);
    }
}

#[test]
#[ignore = "needs pocket-ic; run scripts/test-canister.sh"]
fn many_simultaneous_deadlines_all_finalize() {
    // A burst of collections all coming due in one window must not wedge the
    // timer: process_due caps its work per tick and drains the rest on the
    // near-immediate follow-up tick, so every one still finalizes.
    let (pic, canister) = setup();
    let recipient = wallet(1);

    let n: u64 = 120; // > MAX_DUE_PER_TICK (50): forces multi-tick draining.
    let ids: Vec<Vec<u8>> = (0..n)
        .map(|i| {
            create_collection(&pic, canister, &recipient, i + 1, DURATION)
                .unwrap()
                .collection_id
        })
        .collect();

    pic.advance_time(std::time::Duration::from_secs(DURATION + 5));
    // Several ticks: the first caps out, each schedules a 1s follow-up. Advance
    // a second between ticks so the re-armed timer is due.
    for _ in 0..6 {
        pic.tick();
        pic.advance_time(std::time::Duration::from_secs(2));
    }

    for id in &ids {
        assert_eq!(
            collection_state(&fetch_collection(&pic, canister, id)).state,
            conditional_funding::StateView::Decided {
                outcome: conditional_funding::OutcomeView::Refund
            },
            "every collection in the burst finalized"
        );
    }
}

#[test]
#[ignore = "needs pocket-ic; run scripts/test-canister.sh"]
fn operator_refund_refunds_and_attributes() {
    let (pic, canister) = setup();
    let recipient = wallet(1);

    // FUNDING → operator refund: verdict Refund, attributed, certified.
    let created = create_collection(&pic, canister, &recipient, 1, DURATION).unwrap();
    operator_refund(&pic, canister, &created.collection_id, &operator()).unwrap();
    let collection = fetch_collection(&pic, canister, &created.collection_id);
    let record = collection_state(&collection);
    assert_eq!(
        record.state,
        conditional_funding::StateView::Decided {
            outcome: conditional_funding::OutcomeView::Refund
        }
    );
    // Attributed forever: this refund names the operator, not the clock.
    assert!(record.operator_refunded_at.is_some());
    verify_certified_collection(&pic, canister, &collection);

    // Replay is a no-op on the dead collection; the attribution stays.
    let error = operator_refund(&pic, canister, &created.collection_id, &operator()).unwrap_err();
    assert_eq!(error, "invalid transition");

    // VOTING is open to the operator too.
    let voting = create_collection(&pic, canister, &recipient, 2, DURATION).unwrap();
    released(&pic, canister, &voting.collection_id, &recipient).unwrap();
    operator_refund(&pic, canister, &voting.collection_id, &operator()).unwrap();
    let record = collection_state(&fetch_collection(&pic, canister, &voting.collection_id));
    assert_eq!(
        record.state,
        conditional_funding::StateView::Decided {
            outcome: conditional_funding::OutcomeView::Refund
        }
    );
    assert!(record.operator_refunded_at.is_some());
}

#[test]
#[ignore = "needs pocket-ic; run scripts/test-canister.sh"]
fn operator_refund_rejects_foreign_wallets() {
    let (pic, canister) = setup();
    let recipient = wallet(1);

    let created = create_collection(&pic, canister, &recipient, 1, DURATION).unwrap();
    // Neither the recipient nor a stranger holds the operator's pen.
    for signer in [&recipient, &wallet(9)] {
        let error = operator_refund(&pic, canister, &created.collection_id, signer).unwrap_err();
        assert_eq!(error, "bad signature");
    }
    // The rejected calls left the machine untouched.
    let record = collection_state(&fetch_collection(&pic, canister, &created.collection_id));
    assert_eq!(record.state, conditional_funding::StateView::Funding);
    assert!(record.operator_refunded_at.is_none());
}

#[test]
#[ignore = "needs pocket-ic; run scripts/test-canister.sh"]
fn recipient_cancel_refunds_early_but_not_from_voting() {
    let (pic, canister) = setup();
    let recipient = wallet(1);

    // Only the recipient's own pen opens the early exit.
    let created = create_collection(&pic, canister, &recipient, 1, DURATION).unwrap();
    let error = recipient_cancel(&pic, canister, &created.collection_id, &wallet(9)).unwrap_err();
    assert_eq!(error, "bad signature");

    recipient_cancel(&pic, canister, &created.collection_id, &recipient).unwrap();
    let record = collection_state(&fetch_collection(&pic, canister, &created.collection_id));
    assert_eq!(
        record.state,
        conditional_funding::StateView::Decided {
            outcome: conditional_funding::OutcomeView::Refund
        }
    );
    // The recipient's own cancel is not the operator's censorship move.
    assert!(record.operator_refunded_at.is_none());

    // Replay is a no-op on the dead collection.
    let error = recipient_cancel(&pic, canister, &created.collection_id, &recipient).unwrap_err();
    assert_eq!(error, "invalid transition");

    // "released" hands the work to the vote and closes this door.
    let voting = create_collection(&pic, canister, &recipient, 2, DURATION).unwrap();
    released(&pic, canister, &voting.collection_id, &recipient).unwrap();
    let error = recipient_cancel(&pic, canister, &voting.collection_id, &recipient).unwrap_err();
    assert_eq!(error, "invalid transition");
    assert!(matches!(
        collection_state(&fetch_collection(&pic, canister, &voting.collection_id)).state,
        conditional_funding::StateView::Voting { .. }
    ));
}
