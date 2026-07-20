//! G3 integration: voting weighted by the book (docs/build-plan.md G3).
//! The book is a mock crown-index behind the init override; the real book
//! is exercised by the e2e against live devnet.
//!
//! Driven by scripts/test-canister.sh, hence the #[ignore] markers.

mod common;

use candid::{Encode, Principal};
use common::*;
use conditional_funding::api::VoteArg;
use conditional_funding::{ChoiceView, OutcomeView, StateView, auth};
use pocket_ic::PocketIc;
use serde_bytes::ByteBuf;

/// Creates a collection and releases it: a collection sitting in VOTING.
fn collection_in_voting(
    pic: &PocketIc,
    game: Principal,
    recipient: &Wallet,
    recipient_nonce: u64,
) -> Vec<u8> {
    let created = create_collection(pic, game, recipient, recipient_nonce, DURATION).unwrap();
    ready(pic, game, &created.collection_id, recipient).unwrap();
    created.collection_id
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

fn state_of(pic: &PocketIc, game: Principal, collection_id: &[u8]) -> StateView {
    collection_state(&fetch_collection(pic, game, collection_id)).state
}

#[test]
#[ignore = "needs pocket-ic; run scripts/test-canister.sh"]
fn vote_weight_comes_from_the_book() {
    let (pic, game, index) = setup_with_index();
    let recipient = wallet(1);
    let rich = wallet(3);
    let poor = wallet(4);

    seed_reputation(&pic, index, &rich.address, &recipient.address, 5_000_000);
    let collection_id = collection_in_voting(&pic, game, &recipient, 1);

    cast_vote(&pic, game, &collection_id, &rich, ChoiceView::Done).unwrap();
    let record = collection_state(&fetch_collection(&pic, game, &collection_id));
    assert_eq!(record.votes.len(), 1);
    assert_eq!(record.votes[0].voter.as_slice(), rich.address.as_slice());
    assert_eq!(record.votes[0].weight, 5_000_000);

    // No reputation with this recipient — below the threshold.
    let error = cast_vote(&pic, game, &collection_id, &poor, ChoiceView::Done).unwrap_err();
    assert_eq!(error, "vote weight below threshold");

    // One address, one vote, forever.
    let error = cast_vote(&pic, game, &collection_id, &rich, ChoiceView::NotDone).unwrap_err();
    assert_eq!(error, "duplicate voter");
    let record = collection_state(&fetch_collection(&pic, game, &collection_id));
    assert_eq!(record.votes.len(), 1);
}

#[test]
#[ignore = "needs pocket-ic; run scripts/test-canister.sh"]
fn majority_settles_and_the_record_freezes() {
    let (pic, game, index) = setup_with_index();
    let recipient = wallet(1);
    let a = wallet(3);
    let b = wallet(4);
    let c = wallet(5);

    seed_reputation(&pic, index, &a.address, &recipient.address, 5_000_000);
    seed_reputation(&pic, index, &b.address, &recipient.address, 1_000_000);
    seed_reputation(&pic, index, &c.address, &recipient.address, 5_900_000);

    let collection_id = collection_in_voting(&pic, game, &recipient, 1);
    cast_vote(&pic, game, &collection_id, &a, ChoiceView::Done).unwrap();
    cast_vote(&pic, game, &collection_id, &b, ChoiceView::Done).unwrap();
    cast_vote(&pic, game, &collection_id, &c, ChoiceView::NotDone).unwrap();

    pic.advance_time(std::time::Duration::from_secs(VOTING_PERIOD + 90));
    pic.tick();
    pic.tick();

    // 6.0M done > 5.9M not done at full quorum: settle.
    let collection = fetch_collection(&pic, game, &collection_id);
    let record = collection_state(&collection);
    assert_eq!(
        record.state,
        StateView::Decided {
            outcome: OutcomeView::Settle
        }
    );
    assert_eq!(record.votes.len(), 3);
    verify_certified_collection(&pic, game, &collection);

    // The verdict is written once; from then on the record is frozen.
    let before = collection.data.clone();
    pic.advance_time(std::time::Duration::from_secs(600));
    pic.tick();
    pic.tick();
    let after = fetch_collection(&pic, game, &collection_id);
    assert_eq!(before, after.data);

    // Late votes bounce off the decided collection.
    let late = wallet(6);
    seed_reputation(&pic, index, &late.address, &recipient.address, 9_000_000);
    let error = cast_vote(&pic, game, &collection_id, &late, ChoiceView::NotDone).unwrap_err();
    assert_eq!(error, "invalid transition");
}

#[test]
#[ignore = "needs pocket-ic; run scripts/test-canister.sh"]
fn tie_and_missed_quorum_refund() {
    let (pic, game, index) = setup_with_index();
    let recipient = wallet(1);
    let a = wallet(3);
    let b = wallet(4);
    let lone = wallet(5);

    seed_reputation(&pic, index, &a.address, &recipient.address, 1_000_000);
    seed_reputation(&pic, index, &b.address, &recipient.address, 1_000_000);
    // Enough to vote (>= 100k), not enough for the 150k testnet quorum.
    seed_reputation(&pic, index, &lone.address, &recipient.address, 120_000);

    // Tie: equal weight on both sides refunds.
    let tie = collection_in_voting(&pic, game, &recipient, 1);
    cast_vote(&pic, game, &tie, &a, ChoiceView::Done).unwrap();
    cast_vote(&pic, game, &tie, &b, ChoiceView::NotDone).unwrap();

    // Missed quorum: a lone 120k "yes" is unanimous but below the bar.
    let quorumless = collection_in_voting(&pic, game, &recipient, 2);
    cast_vote(&pic, game, &quorumless, &lone, ChoiceView::Done).unwrap();

    pic.advance_time(std::time::Duration::from_secs(VOTING_PERIOD + 90));
    pic.tick();
    pic.tick();

    for collection_id in [tie, quorumless] {
        assert_eq!(
            state_of(&pic, game, &collection_id),
            StateView::Decided {
                outcome: OutcomeView::Refund
            }
        );
    }
}

#[test]
#[ignore = "needs pocket-ic; run scripts/test-canister.sh"]
fn votes_outside_the_voting_window_are_rejected() {
    let (pic, game, index) = setup_with_index();
    let recipient = wallet(1);
    let voter = wallet(3);
    seed_reputation(&pic, index, &voter.address, &recipient.address, 5_000_000);

    // FUNDING: no voting yet.
    let created = create_collection(&pic, game, &recipient, 1, DURATION).unwrap();
    let error =
        cast_vote(&pic, game, &created.collection_id, &voter, ChoiceView::Done).unwrap_err();
    assert_eq!(error, "invalid transition");
    let record = collection_state(&fetch_collection(&pic, game, &created.collection_id));
    assert!(record.votes.is_empty());
}

#[test]
#[ignore = "needs pocket-ic; run scripts/test-canister.sh"]
fn votes_survive_an_upgrade_and_still_decide_the_verdict() {
    // Votes are the only part of a collection an upgrade could plausibly
    // lose: they are the one field that grows after birth. If post_upgrade
    // dropped or re-encoded them, the tally would run over a different
    // electorate than the one that voted — here the settle would silently
    // become the empty-vote refund, and money that the voters released would
    // stay locked until refund.
    let (pic, game, index) = setup_with_index();
    let recipient = wallet(1);
    let a = wallet(3);
    let b = wallet(4);
    let c = wallet(5);

    seed_reputation(&pic, index, &a.address, &recipient.address, 5_000_000);
    seed_reputation(&pic, index, &b.address, &recipient.address, 1_000_000);
    seed_reputation(&pic, index, &c.address, &recipient.address, 5_900_000);

    let collection_id = collection_in_voting(&pic, game, &recipient, 1);
    cast_vote(&pic, game, &collection_id, &a, ChoiceView::Done).unwrap();
    cast_vote(&pic, game, &collection_id, &b, ChoiceView::Done).unwrap();
    cast_vote(&pic, game, &collection_id, &c, ChoiceView::NotDone).unwrap();

    let before = fetch_collection(&pic, game, &collection_id);
    let before_record = collection_state(&before);
    assert_eq!(before_record.votes.len(), 3);

    pic.upgrade_canister(game, game_wasm(), candid::Encode!().unwrap(), None)
        .expect("upgrade");

    // Byte-for-byte: the stored candid of the record, votes included, and a
    // fresh certificate over exactly those bytes.
    let after = fetch_collection(&pic, game, &collection_id);
    assert_eq!(after.data, before.data, "vote records survive upgrade");
    let after_record = collection_state(&after);
    assert_eq!(after_record.votes, before_record.votes);
    verify_certified_collection(&pic, game, &after);

    // Dedup still knows them: a voter who voted before the upgrade cannot
    // vote again after it.
    let error = cast_vote(&pic, game, &collection_id, &a, ChoiceView::NotDone).unwrap_err();
    assert_eq!(error, "duplicate voter");

    // And the rebuilt timer tallies those same votes: 6.0M done > 5.9M not
    // done at full quorum — the settle the pre-upgrade electorate voted for,
    // not the empty-vote refund.
    pic.advance_time(std::time::Duration::from_secs(VOTING_PERIOD + 90));
    pic.tick();
    pic.tick();
    let decided = fetch_collection(&pic, game, &collection_id);
    let record = collection_state(&decided);
    assert_eq!(
        record.state,
        StateView::Decided {
            outcome: OutcomeView::Settle
        }
    );
    assert_eq!(
        record.votes, before_record.votes,
        "the tally kept the votes"
    );
    verify_certified_collection(&pic, game, &decided);
}

#[test]
#[ignore = "needs pocket-ic; run scripts/test-canister.sh"]
fn votes_reject_unknown_collections_and_foreign_chains() {
    // The chain is half of the collection's key. A vote addressed to a chain
    // the collection does not live on must find nothing: were the key to stop
    // carrying the chain, one signed vote would count on every cluster's copy
    // of the collection at once.
    let (pic, game, index) = setup_with_index();
    let recipient = wallet(1);
    let voter = wallet(3);
    seed_reputation(&pic, index, &voter.address, &recipient.address, 5_000_000);
    let collection_id = collection_in_voting(&pic, game, &recipient, 1);
    const FOREIGN: &str = "solana-mainnet";

    // A collection id nobody ever created.
    let error = cast_vote(&pic, game, &[0xAB; 32], &voter, ChoiceView::Done).unwrap_err();
    assert_eq!(error, "unknown collection");

    // A real collection under a foreign chain, signed honestly for it.
    let message = auth::collection_message(
        FOREIGN,
        &game.to_text(),
        &collection_id,
        &auth::Action::Vote(auth::Choice::Done),
    );
    let arg = VoteArg {
        chain: FOREIGN.to_string(),
        collection_id: ByteBuf::from(collection_id.clone()),
        voter: ByteBuf::from(voter.address.clone()),
        choice: ChoiceView::Done,
        signature: ByteBuf::from(sign(&voter, message.as_bytes())),
    };
    let (result,): (Result<(), String>,) = update(&pic, game, "vote", Encode!(&arg).unwrap());
    assert_eq!(result.unwrap_err(), "unknown collection");

    // The real collection recorded nothing.
    let record = collection_state(&fetch_collection(&pic, game, &collection_id));
    assert!(record.votes.is_empty());
}

#[test]
#[ignore = "needs pocket-ic; run scripts/test-canister.sh"]
fn unconfigured_book_fails_votes_cleanly() {
    // A game with no crown-index anywhere: creation works (no book call),
    // voting errors and records nothing.
    let (pic, game) = setup();
    let recipient = wallet(1);
    let voter = wallet(3);

    let collection_id = collection_in_voting(&pic, game, &recipient, 1);
    let error = cast_vote(&pic, game, &collection_id, &voter, ChoiceView::Done).unwrap_err();
    assert_eq!(error, "crown-index principal is not configured");
    let record = collection_state(&fetch_collection(&pic, game, &collection_id));
    assert!(record.votes.is_empty());
}
