//! E2e helper: builds the participant protocol messages and signs them with
//! wallet keys, so the shell scripts never re-implement the byte protocol.
//!
//! Usage:
//!   participant collection-id <canister-principal> <km_hex> <km_nonce>
//!   participant collection-message <chain> <canister-principal> <collection_id_hex> <action_u8> <payload_hex>
//!   participant create-payload <goal> <duration_secs>
//!   participant sol-sign <keypair.json> <message_hex>
//!   participant sol-address <keypair.json>

use candid::Principal;
use conditional_funding::auth;

fn hex_arg(text: &str) -> Vec<u8> {
    hex::decode(text.strip_prefix("0x").unwrap_or(text)).expect("hex argument")
}

/// Standard solana keypair file: a JSON array of 64 bytes, secret ‖ public.
fn solana_key(path: &str) -> ed25519_dalek::SigningKey {
    let text = std::fs::read_to_string(path).expect("keypair file");
    let bytes: Vec<u8> = text
        .trim()
        .trim_start_matches('[')
        .trim_end_matches(']')
        .split(',')
        .map(|part| part.trim().parse().expect("keypair byte"))
        .collect();
    let secret: [u8; 32] = bytes[..32].try_into().expect("keypair length");
    ed25519_dalek::SigningKey::from_bytes(&secret)
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let out = match args.get(1).map(String::as_str) {
        Some("collection-id") => {
            let [canister, km, km_nonce] = &args[2..] else {
                panic!("collection-id <canister> <km_hex> <km_nonce>");
            };
            let canister = Principal::from_text(canister).expect("principal");
            hex::encode(
                auth::derive_collection_id(
                    canister.as_slice(),
                    &hex_arg(km),
                    km_nonce.parse().expect("km_nonce"),
                )
                .expect("collection id"),
            )
        }
        Some("collection-message") => {
            let [chain, canister, collection_id, action, payload] = &args[2..] else {
                panic!(
                    "collection-message <chain> <canister> <collection_id_hex> <action> <payload_hex>"
                );
            };
            let canister = Principal::from_text(canister).expect("principal");
            hex::encode(auth::collection_message(
                chain,
                canister.as_slice(),
                &hex_arg(collection_id),
                action.parse().expect("action byte"),
                &hex_arg(payload),
            ))
        }
        Some("create-payload") => {
            let [goal, duration] = &args[2..] else {
                panic!("create-payload <goal> <duration_secs>");
            };
            hex::encode(auth::create_payload(
                goal.parse().expect("goal"),
                duration.parse().expect("duration"),
            ))
        }
        Some("sol-sign") => {
            let [keypair, message] = &args[2..] else {
                panic!("sol-sign <keypair.json> <message_hex>");
            };
            use ed25519_dalek::Signer;
            let key = solana_key(keypair);
            hex::encode(key.sign(&hex_arg(message)).to_bytes())
        }
        Some("sol-address") => {
            let [keypair] = &args[2..] else {
                panic!("sol-address <keypair.json>");
            };
            hex::encode(solana_key(keypair).verifying_key().to_bytes())
        }
        _ => panic!("unknown subcommand"),
    };
    println!("{out}");
}
