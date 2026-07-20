//! Shared harness of the PocketIC integration tests: instance setup, wallet
//! signing (an independent re-implementation of the wallet side), collection
//! flows and full offchain certificate verification.

#![allow(dead_code)] // each test binary uses its own subset

use candid::{Decode, Encode, Principal};
use conditional_funding::api::{
    CertifiedCollection, CreateArg, OperatorRefundArg, ReadyArg, RecipientCancelArg,
};
use conditional_funding::{CollectionRecord, auth, collection_key};
use ic_certification::{Certificate, HashTree, LookupResult};
use pocket_ic::{PocketIc, PocketIcBuilder};
use serde_bytes::ByteBuf;
use sha2::{Digest, Sha256};

pub const CHAIN: &str = "solana-devnet";
pub const DURATION: u64 = 86_400;
pub const GOAL: u64 = 20_000_000_000;
/// Mirrors `voting_period` of config/testnet.toml — the profile the test
/// wasm is baked with.
pub const VOTING_PERIOD: u64 = 120;

// ---- instances ----------------------------------------------------------------

pub fn game_wasm() -> Vec<u8> {
    let path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../target/wasm32-unknown-unknown/release/conditional_funding.wasm"
    );
    std::fs::read(path).expect("wasm missing: run scripts/test-canister.sh")
}

fn new_instance() -> (PocketIc, Principal) {
    // The canister sits on the NNS subnet so its certificates carry no
    // delegation and verify directly against the instance root key; the II
    // subnet provides the threshold keys.
    let pic = PocketIcBuilder::new()
        .with_nns_subnet()
        .with_ii_subnet()
        .build();
    let nns = pic.topology().get_nns().expect("nns subnet");
    let canister = pic.create_canister_on_subnet(None, None, nns);
    pic.add_cycles(canister, 10_000_000_000_000);
    (pic, canister)
}

/// The operator wallet every test instance is installed with, via the init
/// override — the baked testnet key's secret lives outside the repo.
pub fn operator() -> Wallet {
    wallet(0xE0)
}

/// A game canister with no book behind it.
pub fn setup() -> (PocketIc, Principal) {
    let (pic, canister) = new_instance();
    let overrides = conditional_funding::Overrides {
        crown_index: None,
        operator_wallet: Some(ByteBuf::from(operator().address)),
    };
    pic.install_canister(
        canister,
        game_wasm(),
        Encode!(&Some(overrides)).unwrap(),
        None,
    );
    (pic, canister)
}

/// A game canister installed with no operator override at all: the baked
/// profile value is then the only authority on who may force a refund.
pub fn setup_without_operator_override() -> (PocketIc, Principal) {
    let (pic, canister) = new_instance();
    let overrides = conditional_funding::Overrides {
        crown_index: None,
        operator_wallet: None,
    };
    pic.install_canister(
        canister,
        game_wasm(),
        Encode!(&Some(overrides)).unwrap(),
        None,
    );
    (pic, canister)
}

/// A game canister wired to the mock book via the init override.
pub fn setup_with_index() -> (PocketIc, Principal, Principal) {
    let (pic, game) = new_instance();
    let nns = pic.topology().get_nns().expect("nns subnet");
    let index = pic.create_canister_on_subnet(None, None, nns);
    pic.add_cycles(index, 10_000_000_000_000);
    let mock_path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/tests/mock-index/target/wasm32-unknown-unknown/release/mock_crown_index.wasm"
    );
    let mock = std::fs::read(mock_path).expect("mock wasm missing: run scripts/test-canister.sh");
    pic.install_canister(index, mock, Encode!().unwrap(), None);

    let overrides = conditional_funding::Overrides {
        crown_index: Some(index),
        operator_wallet: Some(ByteBuf::from(operator().address)),
    };
    pic.install_canister(game, game_wasm(), Encode!(&Some(overrides)).unwrap(), None);
    (pic, game, index)
}

pub fn seed_reputation(
    pic: &PocketIc,
    index: Principal,
    wallet: &[u8],
    recipient: &[u8],
    value: u128,
) {
    let arg = Encode!(
        &CHAIN.to_string(),
        &ByteBuf::from(wallet.to_vec()),
        &ByteBuf::from(recipient.to_vec()),
        &value
    )
    .unwrap();
    pic.update_call(index, Principal::anonymous(), "set_reputation", arg)
        .expect("seed reputation");
}

pub fn now_seconds(pic: &PocketIc) -> u64 {
    pic.get_time().as_nanos_since_unix_epoch() / 1_000_000_000
}

pub fn update<R: for<'a> candid::utils::ArgumentDecoder<'a>>(
    pic: &PocketIc,
    canister: Principal,
    method: &str,
    arg: Vec<u8>,
) -> R {
    let reply = pic
        .update_call(canister, Principal::anonymous(), method, arg)
        .unwrap_or_else(|reject| panic!("{method} rejected: {reject:?}"));
    candid::utils::decode_args(&reply).expect("reply decodes")
}

pub fn query<R: for<'a> candid::utils::ArgumentDecoder<'a>>(
    pic: &PocketIc,
    canister: Principal,
    method: &str,
    arg: Vec<u8>,
) -> R {
    let reply = pic
        .query_call(canister, Principal::anonymous(), method, arg)
        .unwrap_or_else(|reject| panic!("{method} rejected: {reject:?}"));
    candid::utils::decode_args(&reply).expect("reply decodes")
}

// ---- wallets ------------------------------------------------------------------

pub struct Wallet {
    pub key: ed25519_dalek::SigningKey,
    pub address: Vec<u8>,
}

pub fn wallet(seed: u8) -> Wallet {
    let key = ed25519_dalek::SigningKey::from_bytes(&[seed; 32]);
    let address = key.verifying_key().to_bytes().to_vec();
    Wallet { key, address }
}

/// Raw Ed25519 over the protocol message, re-implemented independently of
/// auth.rs.
pub fn sign(wallet: &Wallet, message: &[u8]) -> Vec<u8> {
    use ed25519_dalek::Signer;
    wallet.key.sign(message).to_bytes().to_vec()
}

// ---- flows -------------------------------------------------------------------

#[derive(Debug)]
pub struct Created {
    pub collection_id: Vec<u8>,
}

pub fn create_collection(
    pic: &PocketIc,
    canister: Principal,
    recipient: &Wallet,
    recipient_nonce: u64,
    duration: u64,
) -> Result<Created, String> {
    let collection_id =
        auth::derive_collection_id(canister.as_slice(), &recipient.address, recipient_nonce)
            .unwrap();
    let message = auth::collection_message(
        CHAIN,
        &canister.to_text(),
        &collection_id,
        &auth::Action::Create {
            goal: GOAL,
            duration,
        },
    );
    let arg = CreateArg {
        chain: CHAIN.to_string(),
        recipient: ByteBuf::from(recipient.address.clone()),
        recipient_nonce,
        goal: GOAL,
        duration,
        signature: ByteBuf::from(sign(recipient, message.as_bytes())),
    };
    let (result,): (Result<ByteBuf, String>,) =
        update(pic, canister, "create_collection", Encode!(&arg).unwrap());
    result.map(|id| {
        assert_eq!(id.as_slice(), collection_id.as_slice(), "id parity");
        Created {
            collection_id: collection_id.to_vec(),
        }
    })
}

pub fn ready(
    pic: &PocketIc,
    canister: Principal,
    collection_id: &[u8],
    signer: &Wallet,
) -> Result<(), String> {
    let message = auth::collection_message(
        CHAIN,
        &canister.to_text(),
        collection_id,
        &auth::Action::Ready,
    );
    let arg = ReadyArg {
        chain: CHAIN.to_string(),
        collection_id: ByteBuf::from(collection_id.to_vec()),
        signature: ByteBuf::from(sign(signer, message.as_bytes())),
    };
    let (result,): (Result<(), String>,) = update(pic, canister, "ready", Encode!(&arg).unwrap());
    result
}

pub fn recipient_cancel(
    pic: &PocketIc,
    canister: Principal,
    collection_id: &[u8],
    signer: &Wallet,
) -> Result<(), String> {
    let message = auth::collection_message(
        CHAIN,
        &canister.to_text(),
        collection_id,
        &auth::Action::RecipientCancel,
    );
    let arg = RecipientCancelArg {
        chain: CHAIN.to_string(),
        collection_id: ByteBuf::from(collection_id.to_vec()),
        signature: ByteBuf::from(sign(signer, message.as_bytes())),
    };
    let (result,): (Result<(), String>,) =
        update(pic, canister, "recipient_cancel", Encode!(&arg).unwrap());
    result
}

pub fn operator_refund(
    pic: &PocketIc,
    canister: Principal,
    collection_id: &[u8],
    signer: &Wallet,
) -> Result<(), String> {
    let message = auth::collection_message(
        CHAIN,
        &canister.to_text(),
        collection_id,
        &auth::Action::OperatorRefund,
    );
    let arg = OperatorRefundArg {
        chain: CHAIN.to_string(),
        collection_id: ByteBuf::from(collection_id.to_vec()),
        signature: ByteBuf::from(sign(signer, message.as_bytes())),
    };
    let (result,): (Result<(), String>,) =
        update(pic, canister, "operator_refund", Encode!(&arg).unwrap());
    result
}

pub fn fetch_collection(
    pic: &PocketIc,
    canister: Principal,
    collection_id: &[u8],
) -> CertifiedCollection {
    let (collection,): (Option<CertifiedCollection>,) = query(
        pic,
        canister,
        "get_collection",
        Encode!(&CHAIN.to_string(), &ByteBuf::from(collection_id.to_vec())).unwrap(),
    );
    collection.expect("collection exists")
}

pub fn collection_state(collection: &CertifiedCollection) -> CollectionRecord {
    Decode!(collection.data.as_slice(), CollectionRecord).expect("record decodes")
}

// ---- certificate verification --------------------------------------------------

/// Full offchain verification: BLS against the instance root key, the
/// certified_data binding, the witness path down to sha256(record bytes).
pub fn verify_certified_collection(
    pic: &PocketIc,
    canister: Principal,
    collection: &CertifiedCollection,
) {
    let certificate: Certificate = serde_cbor::from_slice(
        collection
            .certificate
            .as_ref()
            .expect("certificate present"),
    )
    .expect("certificate decodes");
    assert!(
        certificate.delegation.is_none(),
        "NNS-subnet canister: no delegation"
    );

    // 1. Genuine: signed by the root key ("NNS root key" of the instance).
    let root_key = pic.root_key().expect("instance has a root key");
    let bls_key = &root_key[root_key.len() - 96..];
    let mut message = vec![13u8];
    message.extend_from_slice(b"ic-state-root");
    message.extend_from_slice(&certificate.tree.digest());
    ic_verify_bls_signature::verify_bls_signature(&certificate.signature, &message, bls_key)
        .expect("BLS signature verifies against the root key");

    // 2. Bound: the certificate certifies this canister's certified_data.
    let path = [
        b"canister".as_slice(),
        canister.as_slice(),
        b"certified_data",
    ];
    let LookupResult::Found(certified_data) = certificate.tree.lookup_path(&path) else {
        panic!("certified_data not in certificate");
    };

    // 3. Witnessed: the witness digest is the certified root, and its path
    // [collections, collection_key] holds sha256 of the exact record bytes.
    let witness: HashTree = serde_cbor::from_slice(&collection.witness).expect("witness decodes");
    assert_eq!(
        witness.digest().as_slice(),
        certified_data,
        "witness root == certified_data"
    );
    let record = collection_state(collection);
    let key = collection_key(CHAIN, &record.collection_id);
    let LookupResult::Found(leaf) = witness.lookup_path([b"collections".as_slice(), &key]) else {
        panic!("collection key not witnessed");
    };
    let digest: [u8; 32] = Sha256::digest(collection.data.as_slice()).into();
    assert_eq!(leaf, digest, "witness pins the returned bytes");
}
