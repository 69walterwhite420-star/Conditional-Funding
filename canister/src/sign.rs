//! The threshold key tree (docs/game-spec.md §2, §10): every collection gets
//! its own resolver — the Ed25519 pubkey of this canister's threshold key at
//! derivation path [collection_id]. G4 adds the on-demand verdict signing
//! with the same path.

use ic_cdk_management_canister::{
    SchnorrAlgorithm, SchnorrKeyId, SchnorrPublicKeyArgs, schnorr_public_key,
};

fn schnorr_key_id() -> SchnorrKeyId {
    SchnorrKeyId {
        algorithm: SchnorrAlgorithm::Ed25519,
        name: crate::THRESHOLD_KEY.to_string(),
    }
}

/// The RESOLVER birth field of every escrow in one collection: the derived
/// pubkey at path [collection_id]. Fetched once at creation and stored in
/// the collection record; the private key exists nowhere.
pub(crate) async fn collection_resolver(collection_id: &[u8; 32]) -> Result<Vec<u8>, String> {
    let result = schnorr_public_key(&SchnorrPublicKeyArgs {
        canister_id: None,
        derivation_path: vec![collection_id.to_vec()],
        key_id: schnorr_key_id(),
    })
    .await
    .map_err(|error| format!("schnorr_public_key: {error}"))?;
    if result.public_key.len() != 32 {
        return Err("unexpected schnorr public key length".to_string());
    }
    Ok(result.public_key)
}
