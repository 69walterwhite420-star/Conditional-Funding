//! Authorization is a wallet signature, never the calling principal
//! (docs/game-spec.md §5): the message layout the KM and voters sign, its
//! verification, and the collection_id derivation that keys collections and
//! names the resolver derivation path.
//!
//! Byte layouts here are a frozen protocol; the unit tests pin them.

use sha2::{Digest, Sha256};

use crate::ChainSpec;

/// Domain separator of every participant message. Versioned: a canister with
/// different rules is a different game and gets a different domain.
pub const DOMAIN: &[u8] = b"crown:conditional-funding:v1";

/// Tag of the collection_id hash (game-spec §2). Unversioned: it is a key
/// derivation input, not a signature domain.
pub const COLLECTION_TAG: &[u8] = b"crown:conditional-funding";

/// Action bytes of the message protocol. Values are frozen forever.
pub const ACTION_CREATE: u8 = 0;
pub const ACTION_RELEASED: u8 = 1;
pub const ACTION_VOTE: u8 = 2;

/// Vote payload bytes (the single payload byte of ACTION_VOTE).
pub const CHOICE_RELEASED: u8 = 0;
pub const CHOICE_NOT_RELEASED: u8 = 1;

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

/// Length-prefixed part: u32 le length, then the bytes. Variable-length
/// parts are always framed so no two field splits share an encoding.
fn lp(out: &mut Vec<u8>, part: &[u8]) {
    out.extend((part.len() as u32).to_le_bytes());
    out.extend_from_slice(part);
}

/// The message a participant signs about one collection:
/// `DOMAIN ‖ lp(chain) ‖ lp(canister_id) ‖ lp(collection_id) ‖ action ‖ lp(payload)`.
pub fn collection_message(
    chain: &str,
    canister_id: &[u8],
    collection_id: &[u8],
    action: u8,
    payload: &[u8],
) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(DOMAIN);
    lp(&mut out, chain.as_bytes());
    lp(&mut out, canister_id);
    lp(&mut out, collection_id);
    out.push(action);
    lp(&mut out, payload);
    out
}

/// Creation payload: the two KM handles not already inside the collection_id.
pub fn create_payload(goal: u64, duration: u64) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend(goal.to_le_bytes());
    out.extend(duration.to_le_bytes());
    out
}

/// collection_id = sha256(TAG ‖ len(canister_id) u8 ‖ canister_id ‖ km ‖
/// km_nonce_le) — deterministic, published in the drive's link, the key of
/// the collection and the derivation path of its resolver (game-spec §2).
/// The principal is length-prefixed: principals vary in length, so the
/// encoding must be injective.
pub fn derive_collection_id(
    canister_id: &[u8],
    km: &[u8],
    km_nonce: u64,
) -> Result<[u8; 32], AuthError> {
    let km: [u8; 32] = km.try_into().map_err(|_| AuthError::BadFieldLength)?;
    let len: u8 = canister_id
        .len()
        .try_into()
        .map_err(|_| AuthError::BadFieldLength)?;
    let mut hasher = Sha256::new();
    hasher.update(COLLECTION_TAG);
    hasher.update([len]);
    hasher.update(canister_id);
    hasher.update(km);
    hasher.update(km_nonce.to_le_bytes());
    Ok(hasher.finalize().into())
}

/// The escrow address of one contribution, derived from the declared birth
/// fields with the same arithmetic the core's indexer uses (game-spec §7,
/// factory-spec §4). `km` and `resolver` come from the collection record,
/// never from the requester. A wrong declaration derives an address where no
/// escrow will ever exist — a verdict for it is harmless.
pub fn derive_escrow(
    spec: &ChainSpec,
    donor: &[u8],
    km: &[u8],
    gross: u64,
    deadline: u64,
    resolver: &[u8],
    nonce: u64,
) -> Result<Vec<u8>, AuthError> {
    let donor: [u8; 32] = donor.try_into().map_err(|_| AuthError::BadFieldLength)?;
    let km: [u8; 32] = km.try_into().map_err(|_| AuthError::BadFieldLength)?;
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
    // `birth_salt`. The km is the streamer of every escrow in the collection.
    let salt = crown_salt::two_outcome::salt(
        &donor,
        &km,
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
    for (i, spec) in crate::CHAINS.iter().enumerate() {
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
        // Chains must be pairwise distinct in id, domain and factory. The
        // collection_id and the escrow salt are chain-independent, so the
        // cluster is separated only by DOMAIN (factory-spec §2.2): two chain
        // entries sharing a (factory, domain) would derive one resolver and
        // one escrow for the same birth fields, and `request_signature` could
        // then sign two outcomes for one escrow. Refuse such a config to exist.
        for other in crate::CHAINS.iter().skip(i + 1) {
            if spec.id == other.id || spec.domain == other.domain || spec.factory == other.factory {
                return Err(AuthError::MalformedConfig);
            }
        }
    }
    // The baked book principal, when present, must parse. An empty value is
    // legal: the init override supplies it on local replicas (lib.rs).
    if !crate::CROWN_INDEX.is_empty() && candid::Principal::from_text(crate::CROWN_INDEX).is_err() {
        return Err(AuthError::MalformedConfig);
    }
    let bounds = conditional_funding_logic::MIN_APPROVAL_THRESHOLD
        ..conditional_funding_logic::APPROVAL_THRESHOLD_SCALE;
    if !bounds.contains(&crate::APPROVAL_THRESHOLD) {
        return Err(AuthError::MalformedConfig);
    }
    // A quorum below one minimal vote is no quorum at all: a single
    // threshold-weight voter would meet it and settle alone (game-spec §8).
    if crate::QUORUM_WEIGHT < conditional_funding_logic::MIN_VOTE_WEIGHT {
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

    #[test]
    fn collection_message_layout_is_pinned() {
        let message = collection_message(
            "solana-devnet",
            &[0xAA, 0xBB],
            &[0xCC],
            ACTION_RELEASED,
            &[],
        );
        let mut expected = Vec::new();
        expected.extend_from_slice(b"crown:conditional-funding:v1");
        expected.extend(13u32.to_le_bytes());
        expected.extend_from_slice(b"solana-devnet");
        expected.extend(2u32.to_le_bytes());
        expected.extend_from_slice(&[0xAA, 0xBB]);
        expected.extend(1u32.to_le_bytes());
        expected.extend_from_slice(&[0xCC]);
        expected.push(1);
        expected.extend(0u32.to_le_bytes());
        assert_eq!(message, expected);
    }

    #[test]
    fn action_and_choice_bytes_are_pinned() {
        assert_eq!((ACTION_CREATE, ACTION_RELEASED, ACTION_VOTE), (0, 1, 2));
        assert_eq!((CHOICE_RELEASED, CHOICE_NOT_RELEASED), (0, 1));
    }

    #[test]
    fn create_payload_layout_is_pinned() {
        let payload = create_payload(20_000_000_000, 86_400);
        let mut expected = Vec::new();
        expected.extend(20_000_000_000u64.to_le_bytes());
        expected.extend(86_400u64.to_le_bytes());
        assert_eq!(payload, expected);
    }

    // ---- collection_id derivation -----------------------------------------

    // Frozen cross-tool vector, computed independently with python3 hashlib:
    // sha256(b"crown:conditional-funding" + bytes([10]) + bytes([0x01]*10)
    //        + bytes([0x22]*32) + (7).to_bytes(8, "little")).
    const COLLECTION_ID_VECTOR: &str =
        "8290545b8688a98c920c2e4c4979b69a0923c956d205c901a9dd57d94a91cadd";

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
    fn collection_id_rejects_wrong_km_length() {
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
        let message = collection_message("solana-devnet", &[1], &[2; 32], ACTION_RELEASED, &[]);
        let sig = key.sign(&message).to_bytes().to_vec();
        verify_wallet_signature(&message, &sig, &address).unwrap();

        // Foreign signer.
        let other = ed25519_dalek::SigningKey::from_bytes(&[10; 32])
            .verifying_key()
            .to_bytes()
            .to_vec();
        assert_eq!(
            verify_wallet_signature(&message, &sig, &other),
            Err(AuthError::BadSignature)
        );
        // Foreign collection: same signer, different id.
        let foreign = collection_message("solana-devnet", &[1], &[3; 32], ACTION_RELEASED, &[]);
        assert_eq!(
            verify_wallet_signature(&foreign, &sig, &address),
            Err(AuthError::BadSignature)
        );
        // Foreign canister: same collection, different canister_id.
        let foreign = collection_message("solana-devnet", &[2], &[2; 32], ACTION_RELEASED, &[]);
        assert_eq!(
            verify_wallet_signature(&foreign, &sig, &address),
            Err(AuthError::BadSignature)
        );
        // Foreign action: a released signature does not vote.
        let foreign = collection_message(
            "solana-devnet",
            &[1],
            &[2; 32],
            ACTION_VOTE,
            &[CHOICE_RELEASED],
        );
        assert_eq!(
            verify_wallet_signature(&foreign, &sig, &address),
            Err(AuthError::BadSignature)
        );
    }

    #[test]
    fn baked_config_is_valid() {
        validate_config().unwrap();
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
    // computed independently with python3 hashlib over donor ‖ km ‖
    // u64le(1000000) ‖ i64le(1900000000) ‖ resolver ‖ u16le(500) ‖ fee_wallet
    // ‖ u64le(7); the PDA arithmetic itself is parity-tested in crown-derive.
    const SALT_VECTOR: &str = "149c82b09a080ef4c92921d13d974177bfea2dd546ef8b798627e3e4245afe6b";

    #[test]
    fn escrow_matches_reference_salt() {
        let donor = [0x11; 32];
        let km = [0x22; 32];
        let resolver = [0x33; 32];
        let escrow =
            derive_escrow(&spec(), &donor, &km, 1_000_000, 1_900_000_000, &resolver, 7).unwrap();

        let mut hasher = Sha256::new();
        hasher.update(donor);
        hasher.update(km);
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
