//! Authorization is a wallet signature, never the calling principal
//! (docs/game-spec.md §5): the message layout the recipient and voters sign, its
//! verification, and the collection_id derivation that keys collections and
//! names the resolver derivation path.
//!
//! **Messages are UTF-8 text, and that is a hard requirement, not taste.**
//! Wallets refuse to sign bytes they cannot show to a human: Phantom runs
//! `isValidUTF8` over the payload and rejects everything else with "You
//! cannot sign solana transactions using sign message". A binary protocol
//! here means the game is unplayable with the largest Solana wallet — and a
//! signature nobody can read is a signature nobody should be asked for.
//!
//! The text is a frozen protocol; the unit tests pin every line of it. The
//! collection_id below stays binary on purpose: it is a key derivation input,
//! never a signed message.

use sha2::{Digest, Sha256};

use crate::ChainSpec;

/// Domain separator of every participant message, and its first line.
/// Versioned: a canister with different rules is a different game and gets a
/// different domain.
pub const DOMAIN: &str = "crown:conditional-funding:v1";

/// Tag of the collection_id hash (game-spec §2). Unversioned: it is a key
/// derivation input, not a signature domain.
pub const COLLECTION_TAG: &[u8] = b"crown:conditional-funding";

/// The vote, as the message spells it. Words are frozen forever.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Choice {
    Done,
    NotDone,
}

impl Choice {
    pub fn word(self) -> &'static str {
        match self {
            Choice::Done => "done",
            Choice::NotDone => "not_done",
        }
    }
}

/// What the participant is signing for. Carries the fields that belong to
/// that action and nothing else — an action and its payload can no longer
/// disagree, because there is no separate payload.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Action {
    Create { goal: u64, duration: u64 },
    Ready,
    RecipientCancel,
    Vote(Choice),
    OperatorRefund,
}

impl Action {
    /// The word that names the action in the message. Frozen forever.
    pub fn word(&self) -> &'static str {
        match self {
            Action::Create { .. } => "create",
            Action::Ready => "ready",
            Action::RecipientCancel => "cancel",
            Action::Vote(_) => "vote",
            Action::OperatorRefund => "operator-refund",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AuthError {
    UnknownChain,
    BadFieldLength,
    BadSignature,
    MalformedConfig,
    DeadlineOverflow,
    NoAddress,
}

impl AuthError {
    pub fn text(self) -> &'static str {
        match self {
            AuthError::UnknownChain => "unknown chain",
            AuthError::BadFieldLength => "bad field length",
            AuthError::BadSignature => "bad signature",
            AuthError::MalformedConfig => "malformed chain config",
            AuthError::DeadlineOverflow => "deadline does not fit the chain",
            AuthError::NoAddress => "escrow address does not exist",
        }
    }
}

pub fn spec_of(chain: &str) -> Result<&'static ChainSpec, AuthError> {
    crate::CHAINS
        .iter()
        .find(|spec| spec.id == chain)
        .ok_or(AuthError::UnknownChain)
}

/// The message a participant signs about one collection. One field per line,
/// `key: value`, in this exact order:
///
/// ```text
/// crown:conditional-funding:v1
/// action: vote
/// chain: solana-devnet
/// canister: vpyes-67777-77774-qaaeq-cai
/// collection: 8290545b8688a98c920c2e4c4979b69a0923c956d205c901a9dd57d94a91cadd
/// choice: done
/// ```
///
/// `create` adds `goal:` and `duration:`; `ready`, `cancel` and
/// `operator-refund` add nothing.
///
/// The encoding is injective — two different messages cannot render to the
/// same text — because the keys are fixed and ordered, the action decides
/// which keys follow, and no value can contain a newline: the collection id
/// is hex, numbers are decimal, words are a closed vocabulary, and
/// `validate_config` refuses a chain id with anything else in it.
pub fn collection_message(
    chain: &str,
    canister_id: &str,
    collection_id: &[u8],
    action: &Action,
) -> String {
    let mut out = String::new();
    out.push_str(DOMAIN);
    out.push('\n');
    out.push_str(&format!("action: {}\n", action.word()));
    out.push_str(&format!("chain: {chain}\n"));
    out.push_str(&format!("canister: {canister_id}\n"));
    // The collection id is an opaque hash, not an address: hex is its form.
    out.push_str(&format!("collection: {}\n", hex(collection_id)));
    match action {
        Action::Create { goal, duration } => {
            out.push_str(&format!("goal: {goal}\n"));
            out.push_str(&format!("duration: {duration}\n"));
        }
        Action::Vote(choice) => out.push_str(&format!("choice: {}\n", choice.word())),
        Action::Ready | Action::RecipientCancel | Action::OperatorRefund => {}
    }
    out
}

/// Lowercase hex. `hex` is a dev-dependency only, and one line of code is
/// cheaper than making it a runtime one.
fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

/// collection_id = sha256(TAG ‖ len(canister_id) u8 ‖ canister_id ‖ recipient ‖
/// recipient_nonce_le) — deterministic, published in the drive's link, the key of
/// the collection and the derivation path of its resolver (game-spec §2).
/// The principal is length-prefixed: principals vary in length, so the
/// encoding must be injective.
pub fn derive_collection_id(
    canister_id: &[u8],
    recipient: &[u8],
    recipient_nonce: u64,
) -> Result<[u8; 32], AuthError> {
    let recipient: [u8; 32] = recipient
        .try_into()
        .map_err(|_| AuthError::BadFieldLength)?;
    let len: u8 = canister_id
        .len()
        .try_into()
        .map_err(|_| AuthError::BadFieldLength)?;
    let mut hasher = Sha256::new();
    hasher.update(COLLECTION_TAG);
    hasher.update([len]);
    hasher.update(canister_id);
    hasher.update(recipient);
    hasher.update(recipient_nonce.to_le_bytes());
    Ok(hasher.finalize().into())
}

/// The escrow address of one contribution, derived from the declared birth
/// fields with the same arithmetic the core's indexer uses (game-spec §7,
/// factory-spec §4). `recipient` and `resolver` come from the collection record,
/// never from the requester. A wrong declaration derives an address where no
/// escrow will ever exist — a verdict for it is harmless.
pub fn derive_escrow(
    spec: &ChainSpec,
    donor: &[u8],
    recipient: &[u8],
    gross: u64,
    deadline: u64,
    resolver: &[u8],
    nonce: u64,
) -> Result<Vec<u8>, AuthError> {
    let donor: [u8; 32] = donor.try_into().map_err(|_| AuthError::BadFieldLength)?;
    let recipient: [u8; 32] = recipient
        .try_into()
        .map_err(|_| AuthError::BadFieldLength)?;
    let resolver: [u8; 32] = resolver.try_into().map_err(|_| AuthError::BadFieldLength)?;
    // The on-chain program takes deadline as i64; out-of-range is caught here.
    let deadline = i64::try_from(deadline).map_err(|_| AuthError::DeadlineOverflow)?;
    // The game's fee is part of the salt: an escrow born with a price other
    // than this game's derives a different address and never joins a
    // collection.
    let fee_wallet: [u8; 32] = bs58::decode(spec.fee_wallet)
        .into_vec()
        .ok()
        .and_then(|b| b.try_into().ok())
        .ok_or(AuthError::MalformedConfig)?;
    // The shape owns its byte format: `crown-salt` is the single offchain
    // definition of the salt, parity-tested against the deployed program's
    // `birth_salt`. The recipient is the recipient of every escrow in the collection.
    let salt = crown_salt::two_outcome::salt(
        &donor,
        &recipient,
        gross,
        deadline,
        &resolver,
        spec.fee_bps,
        &fee_wallet,
        nonce,
    );

    let program: [u8; 32] = bs58::decode(spec.factory)
        .into_vec()
        .ok()
        .and_then(|b| b.try_into().ok())
        .ok_or(AuthError::MalformedConfig)?;
    let (address, _bump) = crown_derive::solana_pda_address(program, &[b"escrow", &salt])
        .ok_or(AuthError::NoAddress)?;
    Ok(address.to_vec())
}

/// Verifies a wallet signature over `message` by `signer` — the wallet's
/// address bytes. Wallets sign the raw message with Ed25519 (64 bytes),
/// the address being the public key itself.
pub fn verify_wallet_signature(
    message: &[u8],
    signature: &[u8],
    signer: &[u8],
) -> Result<(), AuthError> {
    let signer: [u8; 32] = signer.try_into().map_err(|_| AuthError::BadFieldLength)?;
    let signature: [u8; 64] = signature.try_into().map_err(|_| AuthError::BadSignature)?;
    let key =
        ed25519_dalek::VerifyingKey::from_bytes(&signer).map_err(|_| AuthError::BadSignature)?;
    key.verify_strict(message, &ed25519_dalek::Signature::from_bytes(&signature))
        .map_err(|_| AuthError::BadSignature)
}

/// Deploy-time validation: every baked chain entry must parse and the baked
/// profile must satisfy the logic bounds. A canister with a malformed config
/// must not exist.
pub fn validate_config() -> Result<(), AuthError> {
    validate(
        crate::OPERATOR_WALLET,
        crate::CHAINS,
        crate::CROWN_INDEX,
        crate::APPROVAL_THRESHOLD,
        crate::QUORUM_WEIGHT,
    )
}

/// The rules themselves, over explicit values. In production only the baked
/// profile above is ever passed in; taking the values as arguments is what
/// lets the tests below state which malformed profiles must never boot.
fn validate(
    operator_wallet: &str,
    chains: &[ChainSpec],
    crown_index: &str,
    approval_threshold: u16,
    quorum_weight: u128,
) -> Result<(), AuthError> {
    // The operator wallet is empty until a real deploy pins it (like the
    // book principal); non-empty it must be a valid address.
    if !operator_wallet.is_empty() {
        bs58::decode(operator_wallet)
            .into_vec()
            .ok()
            .filter(|b| b.len() == 32)
            .ok_or(AuthError::MalformedConfig)?;
    }
    for (i, spec) in chains.iter().enumerate() {
        bs58::decode(spec.factory)
            .into_vec()
            .ok()
            .filter(|b| b.len() == 32)
            .ok_or(AuthError::MalformedConfig)?;
        bs58::decode(spec.fee_wallet)
            .into_vec()
            .ok()
            .filter(|b| b.len() == 32)
            .ok_or(AuthError::MalformedConfig)?;
        if spec.fee_bps >= 10_000 {
            return Err(AuthError::MalformedConfig);
        }
        if spec.domain.is_empty() {
            return Err(AuthError::MalformedConfig);
        }
        // The chain id goes into the signed text as a value. A newline (or a
        // control character) in it would let one chain id render a message
        // another chain id could also render — the encoding must stay
        // injective, so refuse such a config to exist at all.
        if spec.id.is_empty()
            || !spec
                .id
                .chars()
                .all(|c| c.is_ascii_graphic() && c != ':' && c != '\n')
        {
            return Err(AuthError::MalformedConfig);
        }
        // Chains must be pairwise distinct in id, domain and factory. The
        // collection_id and the escrow salt are chain-independent, so the
        // cluster is separated only by DOMAIN (factory-spec §2.2): two chain
        // entries sharing a (factory, domain) would derive one resolver and
        // one escrow for the same birth fields, and `request_signature` could
        // then sign two outcomes for one escrow. Refuse such a config to exist.
        for other in chains.iter().skip(i + 1) {
            if spec.id == other.id || spec.domain == other.domain || spec.factory == other.factory {
                return Err(AuthError::MalformedConfig);
            }
        }
    }
    // The baked book principal, when present, must parse. An empty value is
    // legal: the init override supplies it on local replicas (lib.rs).
    if !crown_index.is_empty() && candid::Principal::from_text(crown_index).is_err() {
        return Err(AuthError::MalformedConfig);
    }
    let bounds = conditional_funding_logic::MIN_APPROVAL_THRESHOLD
        ..conditional_funding_logic::APPROVAL_THRESHOLD_SCALE;
    if !bounds.contains(&approval_threshold) {
        return Err(AuthError::MalformedConfig);
    }
    // A quorum below one minimal vote is no quorum at all: a single
    // threshold-weight voter would meet it and settle alone (game-spec §8).
    if quorum_weight < conditional_funding_logic::MIN_VOTE_WEIGHT {
        return Err(AuthError::MalformedConfig);
    }
    Ok(())
}

#[cfg(test)]
#[allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::arithmetic_side_effects,
    clippy::indexing_slicing
)]
mod tests {
    use super::*;

    // ---- frozen message layouts -----------------------------------------

    const CANISTER: &str = "vpyes-67777-77774-qaaeq-cai";
    const COLLECTION: [u8; 32] = [0xCC; 32];
    const COLLECTION_HEX: &str = "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc";

    #[test]
    fn ready_message_is_pinned() {
        assert_eq!(
            collection_message("solana-devnet", CANISTER, &COLLECTION, &Action::Ready),
            format!(
                "crown:conditional-funding:v1\n\
                 action: ready\n\
                 chain: solana-devnet\n\
                 canister: {CANISTER}\n\
                 collection: {COLLECTION_HEX}\n"
            )
        );
    }

    #[test]
    fn recipient_cancel_message_is_pinned() {
        assert_eq!(
            collection_message(
                "solana-devnet",
                CANISTER,
                &COLLECTION,
                &Action::RecipientCancel
            ),
            format!(
                "crown:conditional-funding:v1\n\
                 action: cancel\n\
                 chain: solana-devnet\n\
                 canister: {CANISTER}\n\
                 collection: {COLLECTION_HEX}\n"
            )
        );
    }

    #[test]
    fn operator_refund_message_is_pinned() {
        assert_eq!(
            collection_message(
                "solana-devnet",
                CANISTER,
                &COLLECTION,
                &Action::OperatorRefund
            ),
            format!(
                "crown:conditional-funding:v1\n\
                 action: operator-refund\n\
                 chain: solana-devnet\n\
                 canister: {CANISTER}\n\
                 collection: {COLLECTION_HEX}\n"
            )
        );
    }

    #[test]
    fn create_message_is_pinned() {
        assert_eq!(
            collection_message(
                "solana-devnet",
                CANISTER,
                &COLLECTION,
                &Action::Create {
                    goal: 20_000_000_000,
                    duration: 86_400,
                },
            ),
            format!(
                "crown:conditional-funding:v1\n\
                 action: create\n\
                 chain: solana-devnet\n\
                 canister: {CANISTER}\n\
                 collection: {COLLECTION_HEX}\n\
                 goal: 20000000000\n\
                 duration: 86400\n"
            )
        );
    }

    #[test]
    fn vote_message_is_pinned() {
        for (choice, word) in [(Choice::Done, "done"), (Choice::NotDone, "not_done")] {
            assert_eq!(
                collection_message(
                    "solana-devnet",
                    CANISTER,
                    &COLLECTION,
                    &Action::Vote(choice)
                ),
                format!(
                    "crown:conditional-funding:v1\n\
                     action: vote\n\
                     chain: solana-devnet\n\
                     canister: {CANISTER}\n\
                     collection: {COLLECTION_HEX}\n\
                     choice: {word}\n"
                )
            );
        }
    }

    /// The whole point: a wallet must be able to show this to a human.
    /// Phantom rejects anything that is not valid UTF-8.
    #[test]
    fn every_message_is_printable_ascii() {
        let messages = [
            collection_message("solana-devnet", CANISTER, &COLLECTION, &Action::Ready),
            collection_message(
                "solana-devnet",
                CANISTER,
                &COLLECTION,
                &Action::RecipientCancel,
            ),
            collection_message(
                "solana-devnet",
                CANISTER,
                &COLLECTION,
                &Action::OperatorRefund,
            ),
            collection_message(
                "solana-devnet",
                CANISTER,
                &COLLECTION,
                &Action::Vote(Choice::NotDone),
            ),
            collection_message(
                "solana-devnet",
                CANISTER,
                &[0xFF; 32],
                &Action::Create {
                    goal: u64::MAX,
                    duration: u64::MAX,
                },
            ),
        ];
        for message in messages {
            assert!(
                message
                    .chars()
                    .all(|c| c == '\n' || c.is_ascii_graphic() || c == ' '),
                "not printable: {message:?}"
            );
        }
    }

    /// Cross-tool vector of the collection_id, computed independently with
    /// python hashlib. The id stays binary: it is a key derivation input, not
    /// a message anyone signs.
    const COLLECTION_ID_VECTOR: &str =
        "8290545b8688a98c920c2e4c4979b69a0923c956d205c901a9dd57d94a91cadd";

    /// Injectivity: no two distinct messages may render the same text.
    #[test]
    fn distinct_messages_render_distinctly() {
        let messages = [
            collection_message("solana-devnet", CANISTER, &COLLECTION, &Action::Ready),
            collection_message(
                "solana-devnet",
                CANISTER,
                &COLLECTION,
                &Action::RecipientCancel,
            ),
            collection_message(
                "solana-devnet",
                CANISTER,
                &COLLECTION,
                &Action::OperatorRefund,
            ),
            collection_message(
                "solana-devnet",
                CANISTER,
                &COLLECTION,
                &Action::Vote(Choice::Done),
            ),
            collection_message(
                "solana-devnet",
                CANISTER,
                &COLLECTION,
                &Action::Vote(Choice::NotDone),
            ),
            collection_message("solana-devnet", CANISTER, &[0xCD; 32], &Action::Ready),
            collection_message("solana-mainnet", CANISTER, &COLLECTION, &Action::Ready),
            collection_message("solana-devnet", "aaaaa-aa", &COLLECTION, &Action::Ready),
            collection_message(
                "solana-devnet",
                CANISTER,
                &COLLECTION,
                &Action::Create {
                    goal: 1,
                    duration: 2,
                },
            ),
            collection_message(
                "solana-devnet",
                CANISTER,
                &COLLECTION,
                &Action::Create {
                    goal: 2,
                    duration: 2,
                },
            ),
            collection_message(
                "solana-devnet",
                CANISTER,
                &COLLECTION,
                &Action::Create {
                    goal: 1,
                    duration: 3,
                },
            ),
        ];
        let count = messages.len();
        let seen: std::collections::BTreeSet<String> = messages.into_iter().collect();
        assert_eq!(seen.len(), count, "две разные декларации дали один текст");
    }

    /// The id derivation is the resolver's derivation path: if these bytes
    /// move, every collection's resolver moves with them.
    #[test]
    fn collection_id_matches_reference_vector() {
        let id = derive_collection_id(&[0x01; 10], &[0x22; 32], 7).unwrap();
        let expected: Vec<u8> = COLLECTION_ID_VECTOR
            .as_bytes()
            .chunks(2)
            .map(|pair| u8::from_str_radix(std::str::from_utf8(pair).unwrap(), 16).unwrap())
            .collect();
        assert_eq!(id.to_vec(), expected);
    }

    #[test]
    fn collection_id_rejects_wrong_recipient_length() {
        assert_eq!(
            derive_collection_id(&[0x01; 10], &[0x22; 31], 7),
            Err(AuthError::BadFieldLength)
        );
    }

    #[test]
    fn collection_id_separates_every_input() {
        let base = derive_collection_id(&[0x01; 10], &[0x22; 32], 7).unwrap();
        assert_ne!(
            base,
            derive_collection_id(&[0x02; 10], &[0x22; 32], 7).unwrap()
        );
        assert_ne!(
            base,
            derive_collection_id(&[0x01; 10], &[0x23; 32], 7).unwrap()
        );
        assert_ne!(
            base,
            derive_collection_id(&[0x01; 10], &[0x22; 32], 8).unwrap()
        );
    }

    // ---- signatures -------------------------------------------------------

    #[test]
    fn signature_roundtrip_and_rejections() {
        use ed25519_dalek::Signer;
        let key = ed25519_dalek::SigningKey::from_bytes(&[9; 32]);
        let address = key.verifying_key().to_bytes().to_vec();
        let message = collection_message("solana-devnet", CANISTER, &[2; 32], &Action::Ready);
        let sig = key.sign(message.as_bytes()).to_bytes().to_vec();
        verify_wallet_signature(message.as_bytes(), &sig, &address).unwrap();

        // Foreign signer.
        let other = ed25519_dalek::SigningKey::from_bytes(&[10; 32])
            .verifying_key()
            .to_bytes()
            .to_vec();
        assert_eq!(
            verify_wallet_signature(message.as_bytes(), &sig, &other),
            Err(AuthError::BadSignature)
        );
        // Foreign collection: same signer, different id.
        let foreign = collection_message("solana-devnet", CANISTER, &[3; 32], &Action::Ready);
        assert_eq!(
            verify_wallet_signature(foreign.as_bytes(), &sig, &address),
            Err(AuthError::BadSignature)
        );
        // Foreign canister: same collection, different canister_id.
        let foreign = collection_message("solana-devnet", "aaaaa-aa", &[2; 32], &Action::Ready);
        assert_eq!(
            verify_wallet_signature(foreign.as_bytes(), &sig, &address),
            Err(AuthError::BadSignature)
        );
        // Foreign action: a ready signature does not vote.
        let foreign = collection_message(
            "solana-devnet",
            CANISTER,
            &[2; 32],
            &Action::Vote(Choice::Done),
        );
        assert_eq!(
            verify_wallet_signature(foreign.as_bytes(), &sig, &address),
            Err(AuthError::BadSignature)
        );
    }

    #[test]
    fn baked_config_is_valid() {
        validate_config().unwrap();
    }

    // ---- profiles that must never boot ------------------------------------

    /// A second well-formed chain: distinct in all three fields, so a profile
    /// of `spec()` plus this one is legal and the negatives below can break
    /// exactly one field at a time.
    fn other_chain() -> ChainSpec {
        ChainSpec {
            id: "solana-mainnet",
            factory: "9WzDXwBbmkg8ZTbNMqUxvQRAyrZzDsGYdLVL9zYtAWWM",
            domain: "crown:two-outcome:solana-mainnet",
            ..spec()
        }
    }

    /// The rest of a legal profile around the chains under test.
    fn valid(chains: &[ChainSpec]) -> Result<(), AuthError> {
        validate(
            "9KggtYo5QpWgZLCfQCJx3uuEMRrHmjhRnZRGq15AjCKt",
            chains,
            "",
            5_000,
            150_000,
        )
    }

    #[test]
    fn valid_profile_is_the_baseline() {
        valid(&[spec()]).unwrap();
        valid(&[spec(), other_chain()]).unwrap();
    }

    /// Two chain entries agreeing on factory and domain derive one resolver
    /// and one escrow address for one set of birth fields — the two entries
    /// are then the same escrow under two names, and `request_signature`
    /// would hand out a settle for one collection and a refund for the other
    /// over the very same account. Distinct ids do not save it: the id enters
    /// neither the collection_id nor the salt. Such a canister must not boot.
    #[test]
    fn chains_sharing_a_factory_and_domain_are_refused() {
        let twin = ChainSpec {
            id: "solana-devnet-2",
            ..spec()
        };
        assert_eq!(valid(&[spec(), twin]), Err(AuthError::MalformedConfig));
    }

    /// Each of the three fields alone must be pairwise distinct: a duplicate
    /// id makes `spec_of` pick one entry and ignore the other, a shared
    /// domain or factory collapses two clusters into one signing surface.
    #[test]
    fn chains_must_be_pairwise_distinct_in_every_field() {
        // The pair as a whole is legal (asserted in the baseline above) and
        // stops being legal the moment any one field repeats.
        for clash in [
            ChainSpec {
                id: spec().id,
                ..other_chain()
            },
            ChainSpec {
                domain: spec().domain,
                ..other_chain()
            },
            ChainSpec {
                factory: spec().factory,
                ..other_chain()
            },
        ] {
            assert_eq!(valid(&[spec(), clash]), Err(AuthError::MalformedConfig));
        }
    }

    /// The chain id is rendered into the signed text as a bare value. A colon
    /// or a control character in it would let two different declarations
    /// render the same message, so one signature would authorize both — the
    /// encoding's injectivity is what this refusal buys.
    #[test]
    fn chain_id_must_be_printable_and_colon_free() {
        for bad in [
            "",
            "solana:devnet",
            "solana devnet",
            "solana\ndevnet",
            "sol\u{e9}",
        ] {
            assert_eq!(
                valid(&[ChainSpec { id: bad, ..spec() }]),
                Err(AuthError::MalformedConfig),
                "chain id {bad:?} must not boot"
            );
        }
    }

    /// A fee of the whole scale (or beyond) leaves the recipient nothing: the
    /// escrow's own arithmetic would take the entire gross as commission.
    #[test]
    fn fee_bps_below_the_full_scale() {
        valid(&[ChainSpec {
            fee_bps: 9_999,
            ..spec()
        }])
        .unwrap();
        for bad in [10_000, 65_535] {
            assert_eq!(
                valid(&[ChainSpec {
                    fee_bps: bad,
                    ..spec()
                }]),
                Err(AuthError::MalformedConfig)
            );
        }
    }

    /// The domain is the only thing separating one cluster's verdict messages
    /// from another's; empty, every cluster shares one signing surface.
    #[test]
    fn empty_domain_is_refused() {
        assert_eq!(
            valid(&[ChainSpec {
                domain: "",
                ..spec()
            }]),
            Err(AuthError::MalformedConfig)
        );
    }

    /// factory and fee_wallet are base58 addresses baked into every escrow
    /// derivation. Unparseable, the canister derives no address at all and
    /// hands out no signature — a dead deploy that must never happen.
    #[test]
    fn unparseable_addresses_are_refused() {
        for bad in ["", "not-base58-0OIl", "11111111111111111111111111111111111"] {
            assert_eq!(
                valid(&[ChainSpec {
                    factory: bad,
                    ..spec()
                }]),
                Err(AuthError::MalformedConfig),
                "factory {bad:?} must not boot"
            );
            assert_eq!(
                valid(&[ChainSpec {
                    fee_wallet: bad,
                    ..spec()
                }]),
                Err(AuthError::MalformedConfig),
                "fee_wallet {bad:?} must not boot"
            );
        }
    }

    /// An operator wallet that is not 32 base58 bytes can never verify a
    /// signature, so the operator's refund door would be silently walled up.
    /// Empty is the one legal non-address: it means "no operator".
    #[test]
    fn operator_wallet_is_an_address_or_absent() {
        validate("", &[spec()], "", 5_000, 150_000).unwrap();
        for bad in ["not-base58-0OIl", "11111111111111111111111111111111111"] {
            assert_eq!(
                validate(bad, &[spec()], "", 5_000, 150_000),
                Err(AuthError::MalformedConfig),
                "operator wallet {bad:?} must not boot"
            );
        }
    }

    /// A quorum below one minimal vote is no quorum: a single voter of
    /// threshold weight would meet it alone and settle other people's money
    /// unopposed (game-spec §8).
    #[test]
    fn quorum_below_one_minimal_vote_is_refused() {
        let min = conditional_funding_logic::MIN_VOTE_WEIGHT;
        validate("", &[spec()], "", 5_000, min).unwrap();
        for bad in [0, min - 1] {
            assert_eq!(
                validate("", &[spec()], "", 5_000, bad),
                Err(AuthError::MalformedConfig)
            );
        }
    }

    /// Below a strict majority a weighted minority moves other people's
    /// money; at the full scale no vote could ever exceed the bar and every
    /// collection would refund.
    #[test]
    fn approval_threshold_stays_inside_its_bounds() {
        for bad in [
            0,
            conditional_funding_logic::MIN_APPROVAL_THRESHOLD - 1,
            conditional_funding_logic::APPROVAL_THRESHOLD_SCALE,
            u16::MAX,
        ] {
            assert_eq!(
                validate("", &[spec()], "", bad, 150_000),
                Err(AuthError::MalformedConfig)
            );
        }
    }

    /// The book principal is baked as text; unparseable, every vote would
    /// fail to find the only authority on weight.
    #[test]
    fn unparseable_book_principal_is_refused() {
        validate("", &[spec()], "aaaaa-aa", 5_000, 150_000).unwrap();
        assert_eq!(
            validate("", &[spec()], "not-a-principal", 5_000, 150_000),
            Err(AuthError::MalformedConfig)
        );
    }

    // ---- escrow derivation ------------------------------------------------

    fn spec() -> ChainSpec {
        ChainSpec {
            id: "solana-devnet",
            factory: "83f7ziVs5VeQ8xiDka8zczbfJT4WcxsXQ18cqWwmV5ur",
            domain: "crown:two-outcome:solana-devnet",
            fee_bps: 500,
            // base58 of [0x44; 32], matching the crown-salt reference vector.
            fee_wallet: "5bV6jUfhDHCQVA1WfKBUnXUsboJgoKgkzkKcxr3joew5",
        }
    }

    // Frozen cross-tool vector: salt is sha256 over the exact byte concat,
    // computed independently with python3 hashlib over donor ‖ recipient ‖
    // u64le(1000000) ‖ i64le(1900000000) ‖ resolver ‖ u16le(500) ‖ fee_wallet
    // ‖ u64le(7); the PDA arithmetic itself is parity-tested in crown-derive.
    const SALT_VECTOR: &str = "149c82b09a080ef4c92921d13d974177bfea2dd546ef8b798627e3e4245afe6b";

    #[test]
    fn escrow_matches_reference_salt() {
        let donor = [0x11; 32];
        let recipient = [0x22; 32];
        let resolver = [0x33; 32];
        let escrow = derive_escrow(
            &spec(),
            &donor,
            &recipient,
            1_000_000,
            1_900_000_000,
            &resolver,
            7,
        )
        .unwrap();

        let mut hasher = Sha256::new();
        hasher.update(donor);
        hasher.update(recipient);
        hasher.update(1_000_000u64.to_le_bytes());
        hasher.update(1_900_000_000i64.to_le_bytes());
        hasher.update(resolver);
        hasher.update(500u16.to_le_bytes());
        hasher.update([0x44; 32]);
        hasher.update(7u64.to_le_bytes());
        let salt: [u8; 32] = hasher.finalize().into();
        let expected_salt: Vec<u8> = SALT_VECTOR
            .as_bytes()
            .chunks(2)
            .map(|pair| u8::from_str_radix(std::str::from_utf8(pair).unwrap(), 16).unwrap())
            .collect();
        assert_eq!(salt.to_vec(), expected_salt);

        let program: [u8; 32] = bs58::decode(spec().factory)
            .into_vec()
            .unwrap()
            .try_into()
            .unwrap();
        let (expected, _) = crown_derive::solana_pda_address(program, &[b"escrow", &salt]).unwrap();
        assert_eq!(escrow, expected.to_vec());
    }

    #[test]
    fn escrow_derivation_rejects_bad_inputs() {
        assert_eq!(
            derive_escrow(&spec(), &[0x11; 31], &[0x22; 32], 34, 1, &[0x33; 32], 0),
            Err(AuthError::BadFieldLength)
        );
        assert_eq!(
            derive_escrow(
                &spec(),
                &[0x11; 32],
                &[0x22; 32],
                34,
                u64::MAX,
                &[0x33; 32],
                0
            ),
            Err(AuthError::DeadlineOverflow)
        );
    }
}
