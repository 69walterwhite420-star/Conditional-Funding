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
}

impl AuthError {
    pub fn text(self) -> &'static str {
        match self {
            AuthError::UnknownChain => "unknown chain",
            AuthError::BadFieldLength => "bad field length",
            AuthError::BadSignature => "bad signature",
            AuthError::MalformedConfig => "malformed chain config",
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
    for spec in crate::CHAINS {
        bs58::decode(spec.factory)
            .into_vec()
            .ok()
            .filter(|b| b.len() == 32)
            .ok_or(AuthError::MalformedConfig)?;
        if spec.domain.is_empty() {
            return Err(AuthError::MalformedConfig);
        }
    }
    let bounds = conditional_funding_logic::MIN_APPROVAL_THRESHOLD
        ..conditional_funding_logic::APPROVAL_THRESHOLD_SCALE;
    if !bounds.contains(&crate::APPROVAL_THRESHOLD) {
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
}
