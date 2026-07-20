//! G4 integration: the signature on demand (docs/build-plan.md G4). The
//! byte-for-byte acceptance by the real contract is the e2e's job; here the
//! signature is verified locally against the collection's derived resolver.
//!
//! Driven by scripts/test-canister.sh, hence the #[ignore] markers.

mod common;

use candid::{Encode, Principal};
use common::*;
use conditional_funding::api::{RequestSignatureArg, SignedVerdict, VoteArg};
use conditional_funding::{ChoiceView, OutcomeView, auth, sign};
use pocket_ic::PocketIc;
use serde_bytes::ByteBuf;

const GROSS: u64 = 30_000;
const NONCE: u64 = 7;

fn escrow_deadline(pic: &PocketIc) -> u64 {
    now_seconds(pic) + DURATION + VOTING_PERIOD + 259_200
}

fn request_signature(
    pic: &PocketIc,
    game: Principal,
    collection_id: &[u8],
    donor: &[u8],
    gross: u64,
    deadline: u64,
    nonce: u64,
) -> Result<SignedVerdict, String> {
    let arg = RequestSignatureArg {
        chain: CHAIN.to_string(),
        collection_id: ByteBuf::from(collection_id.to_vec()),
        donor: ByteBuf::from(donor.to_vec()),
        gross,
        deadline,
        nonce,
    };
    let (result,): (Result<SignedVerdict, String>,) =
        update(pic, game, "request_signature", Encode!(&arg).unwrap());
    result
}

fn cast_vote(
    pic: &PocketIc,
    game: Principal,
    collection_id: &[u8],
    voter: &Wallet,
    choice: ChoiceView,
) -> Result<(), String> {
    let signed_choice = match choice {
        ChoiceView::Done => auth::Choice::Done,
        ChoiceView::NotDone => auth::Choice::NotDone,
    };
    let message = auth::collection_message(
        CHAIN,
        &game.to_text(),
        collection_id,
        &auth::Action::Vote(signed_choice),
    );
    let arg = VoteArg {
        chain: CHAIN.to_string(),
        collection_id: ByteBuf::from(collection_id.to_vec()),
        voter: ByteBuf::from(voter.address.clone()),
        choice,
        signature: ByteBuf::from(sign(voter, message.as_bytes())),
    };
    let (result,): (Result<(), String>,) = update(pic, game, "vote", Encode!(&arg).unwrap());
    result
}

/// Drives a collection to a settle verdict: create, release, one heavy vote,
/// wait out the voting period.
fn settled_collection(
    pic: &PocketIc,
    game: Principal,
    index: Principal,
    recipient: &Wallet,
    recipient_nonce: u64,
) -> Vec<u8> {
    let voter = wallet(9);
    seed_reputation(pic, index, &voter.address, &recipient.address, 5_000_000);
    let created = create_collection(pic, game, recipient, recipient_nonce, DURATION).unwrap();
    ready(pic, game, &created.collection_id, recipient).unwrap();
    cast_vote(pic, game, &created.collection_id, &voter, ChoiceView::Done).unwrap();
    pic.advance_time(std::time::Duration::from_secs(VOTING_PERIOD + 90));
    pic.tick();
    pic.tick();
    created.collection_id
}

fn verify(resolver: &[u8], message: &[u8], signature: &[u8]) -> bool {
    let key: [u8; 32] = resolver.try_into().unwrap();
    let signature: [u8; 64] = signature.try_into().unwrap();
    ed25519_dalek::VerifyingKey::from_bytes(&key)
        .unwrap()
        .verify_strict(message, &ed25519_dalek::Signature::from_bytes(&signature))
        .is_ok()
}

#[test]
#[ignore = "needs pocket-ic; run scripts/test-canister.sh"]
fn settle_signature_verifies_and_binds() {
    let (pic, game, index) = setup_with_index();
    let recipient = wallet(1);
    let donor = wallet(2);
    let collection_id = settled_collection(&pic, game, index, &recipient, 1);
    let record = collection_state(&fetch_collection(&pic, game, &collection_id));
    let deadline = escrow_deadline(&pic);

    let verdict = request_signature(
        &pic,
        game,
        &collection_id,
        &donor.address,
        GROSS,
        deadline,
        NONCE,
    )
    .unwrap();
    assert_eq!(verdict.outcome, OutcomeView::Settle);

    // The escrow address equals an independent local derivation.
    let spec = auth::spec_of(CHAIN).unwrap();
    let escrow = auth::derive_escrow(
        spec,
        &donor.address,
        &recipient.address,
        GROSS,
        deadline,
        &record.resolver,
        NONCE,
    )
    .unwrap();
    assert_eq!(verdict.escrow.as_slice(), escrow.as_slice());

    // The signature verifies against the collection's resolver over the
    // exact contract message — outcome 0 — and nothing else.
    let program: Vec<u8> = bs58::decode(spec.factory).into_vec().unwrap();
    let message = sign::verdict_message(spec.domain, &program, &escrow, 0);
    assert!(verify(&record.resolver, &message, &verdict.signature));

    // Not the other outcome.
    let refund_message = sign::verdict_message(spec.domain, &program, &escrow, 1);
    assert!(!verify(
        &record.resolver,
        &refund_message,
        &verdict.signature
    ));

    // Not another escrow (a different contribution nonce).
    let other = auth::derive_escrow(
        spec,
        &donor.address,
        &recipient.address,
        GROSS,
        deadline,
        &record.resolver,
        NONCE + 1,
    )
    .unwrap();
    let other_message = sign::verdict_message(spec.domain, &program, &other, 0);
    assert!(!verify(
        &record.resolver,
        &other_message,
        &verdict.signature
    ));

    // A retry re-signs the same outcome; both signatures verify.
    let again = request_signature(
        &pic,
        game,
        &collection_id,
        &donor.address,
        GROSS,
        deadline,
        NONCE,
    )
    .unwrap();
    assert_eq!(again.outcome, OutcomeView::Settle);
    assert!(verify(&record.resolver, &message, &again.signature));
}

#[test]
#[ignore = "needs pocket-ic; run scripts/test-canister.sh"]
fn foreign_collections_never_share_a_signature() {
    let (pic, game, index) = setup_with_index();
    let recipient = wallet(1);
    let donor = wallet(2);
    let settled = settled_collection(&pic, game, index, &recipient, 1);
    let deadline = escrow_deadline(&pic);

    // A second settled collection of the same recipient: its resolver differs, so
    // the same declared birth fields derive a different escrow and the
    // signatures never cross.
    let other = settled_collection(&pic, game, index, &recipient, 2);
    let a =
        request_signature(&pic, game, &settled, &donor.address, GROSS, deadline, NONCE).unwrap();
    let b = request_signature(&pic, game, &other, &donor.address, GROSS, deadline, NONCE).unwrap();
    assert_ne!(a.escrow, b.escrow);

    let record_a = collection_state(&fetch_collection(&pic, game, &settled));
    let record_b = collection_state(&fetch_collection(&pic, game, &other));
    let spec = auth::spec_of(CHAIN).unwrap();
    let program: Vec<u8> = bs58::decode(spec.factory).into_vec().unwrap();

    // A's signature is dead against B's resolver and vice versa, even over
    // each one's own message.
    let message_a = sign::verdict_message(spec.domain, &program, &a.escrow, 0);
    assert!(verify(&record_a.resolver, &message_a, &a.signature));
    assert!(!verify(&record_b.resolver, &message_a, &a.signature));
    let message_b = sign::verdict_message(spec.domain, &program, &b.escrow, 0);
    assert!(verify(&record_b.resolver, &message_b, &b.signature));
    assert!(!verify(&record_a.resolver, &message_b, &b.signature));
}

#[test]
#[ignore = "needs pocket-ic; run scripts/test-canister.sh"]
fn no_verdict_no_signature_and_refund_signs_refund() {
    let (pic, game, index) = setup_with_index();
    let recipient = wallet(1);
    let donor = wallet(2);
    let _ = index;

    // FUNDING: no verdict yet, no signature at all.
    let created = create_collection(&pic, game, &recipient, 1, DURATION).unwrap();
    let deadline = escrow_deadline(&pic);
    let error = request_signature(
        &pic,
        game,
        &created.collection_id,
        &donor.address,
        GROSS,
        deadline,
        NONCE,
    )
    .unwrap_err();
    assert_eq!(error, "collection not decided");

    // Expired without a release: every membership-proving escrow gets the
    // same refund outcome.
    pic.advance_time(std::time::Duration::from_secs(DURATION + 90));
    pic.tick();
    pic.tick();
    let verdict = request_signature(
        &pic,
        game,
        &created.collection_id,
        &donor.address,
        GROSS,
        deadline,
        NONCE,
    )
    .unwrap();
    assert_eq!(verdict.outcome, OutcomeView::Refund);

    let record = collection_state(&fetch_collection(&pic, game, &created.collection_id));
    let spec = auth::spec_of(CHAIN).unwrap();
    let program: Vec<u8> = bs58::decode(spec.factory).into_vec().unwrap();
    let message = sign::verdict_message(spec.domain, &program, &verdict.escrow, 1);
    assert!(verify(&record.resolver, &message, &verdict.signature));
    // The settle byte was never signed.
    let settle_message = sign::verdict_message(spec.domain, &program, &verdict.escrow, 0);
    assert!(!verify(
        &record.resolver,
        &settle_message,
        &verdict.signature
    ));
}

#[test]
#[ignore = "needs pocket-ic; run scripts/test-canister.sh"]
fn signature_requests_for_unknown_chains_and_collections_are_refused() {
    // `request_signature` is the permissionless door, so both its lookups
    // must fail closed. An unserved chain must never reach the derivation: a
    // chain without a pinned factory and domain has no escrow arithmetic to
    // derive against. And a collection id nobody created has no recorded
    // verdict — signing for it would be signing an outcome the machine never
    // reached.
    let (pic, game, index) = setup_with_index();
    let recipient = wallet(1);
    let donor = wallet(2);
    let collection_id = settled_collection(&pic, game, index, &recipient, 1);
    let deadline = escrow_deadline(&pic);

    // A chain this build does not serve, on a collection that does exist.
    let arg = RequestSignatureArg {
        chain: "solana-mainnet".to_string(),
        collection_id: ByteBuf::from(collection_id.clone()),
        donor: ByteBuf::from(donor.address.clone()),
        gross: GROSS,
        deadline,
        nonce: NONCE,
    };
    let (result,): (Result<SignedVerdict, String>,) =
        update(&pic, game, "request_signature", Encode!(&arg).unwrap());
    assert_eq!(result.unwrap_err(), "unknown chain");

    // A served chain, a collection nobody created.
    let error = request_signature(
        &pic,
        game,
        &[0xAB; 32],
        &donor.address,
        GROSS,
        deadline,
        NONCE,
    )
    .unwrap_err();
    assert_eq!(error, "unknown collection");
}

#[test]
#[ignore = "needs pocket-ic; run scripts/test-canister.sh"]
fn a_collection_with_no_contributions_still_settles() {
    // Recorded behaviour, not a wish: the canister is blind to contributions
    // (game-spec §2), so a collection nobody ever funded runs the same
    // machine and reaches the same settle its voters chose. It then signs
    // that settle for any declared birth fields — the escrow those fields
    // derive simply does not exist on chain, and a verdict for an account
    // that was never born moves nothing. Should this ever start refunding
    // instead, the canister would have grown an opinion about sums it is not
    // allowed to have.
    let (pic, game, index) = setup_with_index();
    let recipient = wallet(1);
    let collection_id = settled_collection(&pic, game, index, &recipient, 1);

    let record = collection_state(&fetch_collection(&pic, game, &collection_id));
    assert_eq!(
        record.state,
        conditional_funding::StateView::Decided {
            outcome: OutcomeView::Settle
        }
    );

    // Wholly fictional birth fields: no escrow was ever created in this test.
    let ghost_donor = wallet(0x5A);
    let verdict = request_signature(
        &pic,
        game,
        &collection_id,
        &ghost_donor.address,
        GROSS,
        escrow_deadline(&pic),
        NONCE,
    )
    .unwrap();
    assert_eq!(verdict.outcome, OutcomeView::Settle);

    // And it is a real settle signature: outcome byte 0 over the derived
    // address, verifying against the collection's own resolver.
    let spec = auth::spec_of(CHAIN).unwrap();
    let program: Vec<u8> = bs58::decode(spec.factory).into_vec().unwrap();
    let message = sign::verdict_message(spec.domain, &program, &verdict.escrow, 0);
    assert!(verify(&record.resolver, &message, &verdict.signature));
}

#[test]
#[ignore = "needs pocket-ic; run scripts/test-canister.sh"]
fn operator_refund_signature_verifies() {
    // The operator's forced verdict travels the ordinary signature path:
    // request_signature hands out outcome 1 for any member escrow, and the
    // signature verifies against the collection's resolver.
    let (pic, game) = setup();
    let recipient = wallet(1);
    let donor = wallet(2);
    let created = create_collection(&pic, game, &recipient, 1, DURATION).unwrap();
    let deadline = escrow_deadline(&pic);

    // No verdict yet — no signature.
    let error = request_signature(
        &pic,
        game,
        &created.collection_id,
        &donor.address,
        GROSS,
        deadline,
        NONCE,
    )
    .unwrap_err();
    assert_eq!(error, "collection not decided");

    operator_refund(&pic, game, &created.collection_id, &operator()).unwrap();
    let verdict = request_signature(
        &pic,
        game,
        &created.collection_id,
        &donor.address,
        GROSS,
        deadline,
        NONCE,
    )
    .unwrap();
    assert_eq!(verdict.outcome, OutcomeView::Refund);

    let record = collection_state(&fetch_collection(&pic, game, &created.collection_id));
    let spec = auth::spec_of(CHAIN).unwrap();
    let program: Vec<u8> = bs58::decode(spec.factory).into_vec().unwrap();
    let message = sign::verdict_message(spec.domain, &program, &verdict.escrow, 1);
    assert!(verify(&record.resolver, &message, &verdict.signature));

    // Not the settle outcome: the operator's door opens one way only.
    let settle_message = sign::verdict_message(spec.domain, &program, &verdict.escrow, 0);
    assert!(!verify(
        &record.resolver,
        &settle_message,
        &verdict.signature
    ));
}
