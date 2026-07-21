//! The Candid surface. Updates are exactly the frozen allowlist; every one
//! authorizes by wallet signature, never by principal. Queries are free,
//! permissionless, and `get_collection` carries certificate + witness.

use candid::CandidType;
use conditional_funding_logic as logic;
use serde::Deserialize;
use serde_bytes::ByteBuf;

use crate::auth;

fn step_error_text(error: logic::StepError) -> String {
    match error {
        logic::StepError::InvalidTransition => "invalid transition",
        logic::StepError::WeightBelowThreshold => "vote weight below threshold",
        logic::StepError::DuplicateVoter => "duplicate voter",
        logic::StepError::Overflow => "arithmetic overflow",
    }
    .to_string()
}

fn create_error_text(error: logic::CreateError) -> String {
    match error {
        logic::CreateError::DurationOutOfRange => "duration out of range",
        logic::CreateError::ThresholdOutOfRange => "approval threshold out of range",
    }
    .to_string()
}

/// Raw principal bytes — the collection_id hashes these, and that derivation
/// must not move.
fn canister_id() -> Vec<u8> {
    ic_cdk::api::canister_self().as_slice().to_vec()
}

/// The same principal in text form, as the signed message shows it.
fn canister_text() -> String {
    ic_cdk::api::canister_self().to_text()
}

fn profile() -> logic::Profile {
    logic::Profile {
        voting_period: crate::VOTING_PERIOD,
        approval_threshold: crate::APPROVAL_THRESHOLD,
        quorum_weight: crate::QUORUM_WEIGHT,
    }
}

// ---- updates -----------------------------------------------------------------

#[derive(CandidType, Deserialize)]
pub struct CreateArg {
    pub chain: String,
    pub recipient: ByteBuf,
    pub recipient_nonce: u64,
    pub goal: u64,
    pub duration: u64,
    pub signature: ByteBuf,
}

/// Opens a collection: derives collection_id from (canister, recipient, recipient_nonce),
/// checks the recipient's signature over (collection_id, goal, duration), fetches
/// the collection's own resolver key at derivation path [collection_id] and
/// births the machine in FUNDING (docs/game-spec.md §2, §4).
#[ic_cdk::update]
async fn create_collection(arg: CreateArg) -> Result<ByteBuf, String> {
    auth::spec_of(&arg.chain).map_err(|e| e.text().to_string())?;
    let collection_id =
        auth::derive_collection_id(&canister_id(), &arg.recipient, arg.recipient_nonce)
            .map_err(|e| e.text().to_string())?;
    let key = crate::collection_key(&arg.chain, &collection_id);
    if crate::collection_exists(&key) {
        return Err("collection already exists".to_string());
    }

    let message = auth::collection_message(
        &arg.chain,
        &canister_text(),
        &collection_id,
        &auth::Action::Create {
            goal: arg.goal,
            duration: arg.duration,
        },
    );
    auth::verify_wallet_signature(message.as_bytes(), &arg.signature, &arg.recipient)
        .map_err(|e| e.text().to_string())?;

    // Validate the handles before paying for the key derivation call; the
    // real birth happens after the await with a fresh clock.
    logic::create(crate::now_seconds(), &profile(), arg.duration).map_err(create_error_text)?;

    let resolver = crate::sign::collection_resolver(&collection_id).await?;

    // The key call yielded execution: another message may have created the
    // same collection across the await. The stored record must never flip.
    if crate::collection_exists(&key) {
        return Err("collection already exists".to_string());
    }
    let collection =
        logic::create(crate::now_seconds(), &profile(), arg.duration).map_err(create_error_text)?;

    // A fresh collection is FUNDING with no votes, exactly what these fields
    // carry; no absorb needed — the state machine has not moved yet.
    let record = crate::CollectionRecord {
        chain: arg.chain,
        collection_id: ByteBuf::from(collection_id.to_vec()),
        recipient: arg.recipient,
        recipient_nonce: arg.recipient_nonce,
        goal: arg.goal,
        resolver: ByteBuf::from(resolver),
        created_at: collection.created_at,
        duration: collection.duration,
        voting_period: collection.voting_period,
        approval_threshold: collection.approval_threshold,
        quorum_weight: collection.quorum_weight,
        state: crate::state_to_view(&collection.state),
        votes: Vec::new(),
        operator_refunded_at: None,
    };
    crate::save_collection(&record);
    Ok(ByteBuf::from(collection_id.to_vec()))
}

#[derive(CandidType, Deserialize)]
pub struct ReadyArg {
    pub chain: String,
    pub collection_id: ByteBuf,
    pub signature: ByteBuf,
}

/// The recipient's only move: "I'm ready" — closes funding, opens voting. Not a
/// payout button (docs/game-spec.md §4). Time transitions that became due
/// persist even when the action itself is rejected.
#[ic_cdk::update]
fn ready(arg: ReadyArg) -> Result<(), String> {
    let key = crate::collection_key(&arg.chain, &arg.collection_id);
    let mut record =
        crate::load_collection(&key).ok_or_else(|| "unknown collection".to_string())?;

    let message = auth::collection_message(
        &arg.chain,
        &canister_text(),
        &arg.collection_id,
        &auth::Action::Ready,
    );
    auth::verify_wallet_signature(message.as_bytes(), &arg.signature, &record.recipient)
        .map_err(|e| e.text().to_string())?;

    let before = record.clone();
    let mut collection = record.to_logic();
    let result = logic::step(&mut collection, logic::Action::Ready, crate::now_seconds());
    record.absorb(&collection);
    if record != before {
        crate::save_collection(&record);
    }
    result.map_err(step_error_text)
}

#[derive(CandidType, Deserialize)]
pub struct RecipientCancelArg {
    pub chain: String,
    pub collection_id: ByteBuf,
    pub signature: ByteBuf,
}

/// The recipient aborts their own collection early (docs/game-spec.md §4): refund
/// for everyone without waiting out the duration. FUNDING only — "ready"
/// hands the work to the vote and closes this door.
#[ic_cdk::update]
fn recipient_cancel(arg: RecipientCancelArg) -> Result<(), String> {
    let key = crate::collection_key(&arg.chain, &arg.collection_id);
    let mut record =
        crate::load_collection(&key).ok_or_else(|| "unknown collection".to_string())?;

    let message = auth::collection_message(
        &arg.chain,
        &canister_text(),
        &arg.collection_id,
        &auth::Action::RecipientCancel,
    );
    auth::verify_wallet_signature(message.as_bytes(), &arg.signature, &record.recipient)
        .map_err(|e| e.text().to_string())?;

    let before = record.clone();
    let mut collection = record.to_logic();
    let result = logic::step(
        &mut collection,
        logic::Action::RecipientCancel,
        crate::now_seconds(),
    );
    record.absorb(&collection);
    if record != before {
        crate::save_collection(&record);
    }
    result.map_err(step_error_text)
}

#[derive(CandidType, Deserialize)]
pub struct OperatorRefundArg {
    pub chain: String,
    pub collection_id: ByteBuf,
    pub signature: ByteBuf,
}

/// The platform operator's censorship move (game-spec §11): forces the
/// refund verdict on any collection the clock has not decided yet. The only
/// power is returning the donors' own money — settle has no such
/// door. Attributed forever in the certified record; the text takedown is
/// the server's own half of the same button.
#[ic_cdk::update]
fn operator_refund(arg: OperatorRefundArg) -> Result<(), String> {
    let key = crate::collection_key(&arg.chain, &arg.collection_id);
    let mut record =
        crate::load_collection(&key).ok_or_else(|| "unknown collection".to_string())?;

    let operator = crate::operator_wallet().ok_or("no operator wallet configured")?;
    let message = auth::collection_message(
        &arg.chain,
        &canister_text(),
        &arg.collection_id,
        &auth::Action::OperatorRefund,
    );
    auth::verify_wallet_signature(message.as_bytes(), &arg.signature, &operator)
        .map_err(|e| e.text().to_string())?;

    let now = crate::now_seconds();
    let before = record.clone();
    let mut collection = record.to_logic();
    let result = logic::step(&mut collection, logic::Action::OperatorRefund, now);
    record.absorb(&collection);
    if result.is_ok() {
        record.operator_refunded_at = Some(now);
    }
    if record != before {
        crate::save_collection(&record);
    }
    result.map_err(step_error_text)
}

#[derive(CandidType, Deserialize)]
pub struct VoteArg {
    pub chain: String,
    pub collection_id: ByteBuf,
    pub voter: ByteBuf,
    pub choice: crate::ChoiceView,
    pub signature: ByteBuf,
}

/// One vote (docs/game-spec.md §8). Order: signature, time, dedup, then the
/// paid weight call; the machine revalidates everything after the await —
/// the voting window may have closed while the book was answering.
#[ic_cdk::update]
async fn vote(arg: VoteArg) -> Result<(), String> {
    let key = crate::collection_key(&arg.chain, &arg.collection_id);
    let mut record =
        crate::load_collection(&key).ok_or_else(|| "unknown collection".to_string())?;

    // Authorize before touching state: a bogus signature must never cost a
    // certified write. The message binds neither time nor state, so it is
    // checked first (game-spec §8: signature, dedup, then weight).
    let choice = match arg.choice {
        crate::ChoiceView::Done => auth::Choice::Done,
        crate::ChoiceView::NotDone => auth::Choice::NotDone,
    };
    let message = auth::collection_message(
        &arg.chain,
        &canister_text(),
        &arg.collection_id,
        &auth::Action::Vote(choice),
    );
    auth::verify_wallet_signature(message.as_bytes(), &arg.signature, &arg.voter)
        .map_err(|e| e.text().to_string())?;

    // Time first, persisted: a late timer never extends the window. Only a
    // real due transition needs persisting — an unchanged tick (a signed vote
    // on a Funding or already-decided collection) must not cost a certified
    // write, or it would be a cheap griefing vector.
    let before = record.state.clone();
    let mut collection = record.to_logic();
    logic::step(&mut collection, logic::Action::Tick, crate::now_seconds())
        .map_err(step_error_text)?;
    record.absorb(&collection);
    if record.state != before {
        crate::save_collection(&record);
    }
    if !matches!(record.state, crate::StateView::Voting { .. }) {
        return Err("invalid transition".to_string());
    }

    // Dedup before paying for the book call; the machine dedups again after.
    if record.votes.iter().any(|vote| vote.voter == arg.voter) {
        return Err("duplicate voter".to_string());
    }

    let weight = crate::weight::reputation(&arg.chain, &arg.voter, &record.recipient).await?;

    // The await yielded: reload the truth and let the machine judge. Persist
    // only a real change — a rejected vote must not cost a certified write.
    let mut record =
        crate::load_collection(&key).ok_or_else(|| "unknown collection".to_string())?;
    let before = record.clone();
    let mut collection = record.to_logic();
    let result = logic::step(
        &mut collection,
        logic::Action::Vote(logic::Vote {
            voter: logic::Voter(arg.voter.to_vec()),
            choice: match arg.choice {
                crate::ChoiceView::Done => logic::Choice::Done,
                crate::ChoiceView::NotDone => logic::Choice::NotDone,
            },
            weight,
        }),
        crate::now_seconds(),
    );
    record.absorb(&collection);
    if record != before {
        crate::save_collection(&record);
    }
    result.map_err(step_error_text)
}

#[derive(CandidType, Deserialize)]
pub struct RequestSignatureArg {
    pub chain: String,
    pub collection_id: ByteBuf,
    pub donor: ByteBuf,
    pub gross: u64,
    pub deadline: u64,
    pub nonce: u64,
}

#[derive(CandidType, Deserialize, Debug)]
pub struct SignedVerdict {
    pub escrow: ByteBuf,
    pub outcome: crate::OutcomeView,
    pub signature: ByteBuf,
}

/// The signature on demand (docs/game-spec.md §7). Permissionless: the right
/// is the derivation arithmetic, not who sends the call. `recipient` and `resolver` come
/// from the collection record, so a foreign recipient or resolver is underivable by
/// construction; nothing is stored — a retry re-signs the same recorded
/// outcome, and two outcomes for one collection never exist.
#[ic_cdk::update]
async fn request_signature(arg: RequestSignatureArg) -> Result<SignedVerdict, String> {
    let spec = auth::spec_of(&arg.chain).map_err(|e| e.text().to_string())?;
    let key = crate::collection_key(&arg.chain, &arg.collection_id);
    let mut record =
        crate::load_collection(&key).ok_or_else(|| "unknown collection".to_string())?;

    // Time first: a due tally must not wait for the global timer. Persist
    // only a real transition — an unchanged tick must not cost a certified
    // write.
    let before = record.state.clone();
    let mut collection = record.to_logic();
    logic::step(&mut collection, logic::Action::Tick, crate::now_seconds())
        .map_err(step_error_text)?;
    record.absorb(&collection);
    if record.state != before {
        crate::save_collection(&record);
    }
    let record = record;
    let crate::StateView::Decided { outcome } = record.state else {
        return Err("collection not decided".to_string());
    };

    let escrow = auth::derive_escrow(
        spec,
        &arg.donor,
        &record.recipient,
        arg.gross,
        arg.deadline,
        &record.resolver,
        arg.nonce,
    )
    .map_err(|e| e.text().to_string())?;

    // The contract outcome index of the recorded verdict (factory-spec §2.2).
    let outcome_byte = match outcome {
        crate::OutcomeView::Settle => 0u8,
        crate::OutcomeView::Refund => 1u8,
    };
    let program = bs58::decode(spec.factory)
        .into_vec()
        .map_err(|_| "malformed factory program id")?;
    let message = crate::sign::verdict_message(spec.domain, &program, &escrow, outcome_byte);
    let signature =
        crate::sign::sign_verdict(&record.collection_id, &record.resolver, &message).await?;
    Ok(SignedVerdict {
        escrow: ByteBuf::from(escrow),
        outcome,
        signature: ByteBuf::from(signature),
    })
}

// ---- queries -----------------------------------------------------------------

#[derive(CandidType, Deserialize)]
pub struct CertifiedCollection {
    /// The exact stored candid bytes of CollectionRecord; the witness pins
    /// their sha256, the certificate signs the witness root.
    pub data: ByteBuf,
    pub certificate: Option<ByteBuf>,
    pub witness: ByteBuf,
}

#[ic_cdk::query]
fn get_collection(chain: String, collection_id: ByteBuf) -> Option<CertifiedCollection> {
    let key = crate::collection_key(&chain, &collection_id);
    let data = crate::load_collection_bytes(&key)?;
    Some(CertifiedCollection {
        data: ByteBuf::from(data),
        certificate: ic_cdk::api::data_certificate().map(ByteBuf::from),
        witness: ByteBuf::from(crate::certify::witness(&key)),
    })
}

#[ic_cdk::query]
fn list_collections(chain: String, recipient: ByteBuf) -> Vec<ByteBuf> {
    crate::collections_of_recipient(&chain, &recipient)
        .into_iter()
        .map(ByteBuf::from)
        .collect()
}

/// The RESOLVER birth field for escrows of one collection: its derived
/// Ed25519 pubkey. Every donor needs it to call `create_escrow`.
#[ic_cdk::query]
fn get_resolver(chain: String, collection_id: ByteBuf) -> Option<ByteBuf> {
    let record = crate::load_collection(&crate::collection_key(&chain, &collection_id))?;
    Some(record.resolver)
}

#[ic_cdk::query]
fn get_logic_version() -> u32 {
    logic::LOGIC_VERSION
}
