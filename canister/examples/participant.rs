//! E2e helper: builds the participant protocol messages and signs them with
//! wallet keys, so the shell scripts never re-implement the byte protocol.
//!
//! Usage:
//!   participant collection-id <canister-principal> <recipient_hex> <recipient_nonce>
//!   participant collection-message <chain> <canister-principal> <collection_id_hex> <action> [args]
//!       action: create <goal> <duration> | released | vote <released|not_released>
//!   participant sol-sign <keypair.json> <message-file>
//!   participant sol-address <keypair.json>

use candid::Principal;
use conditional_funding::auth::{self, Action, Choice};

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
            let [canister, recipient, recipient_nonce] = &args[2..] else {
                panic!("collection-id <canister> <recipient_hex> <recipient_nonce>");
            };
            let canister = Principal::from_text(canister).expect("principal");
            hex::encode(
                auth::derive_collection_id(
                    canister.as_slice(),
                    &hex_arg(recipient),
                    recipient_nonce.parse().expect("recipient_nonce"),
                )
                .expect("collection id"),
            )
        }
        Some("collection-message") => {
            let (chain, canister, collection_id) = (&args[2], &args[3], hex_arg(&args[4]));
            let canister = Principal::from_text(canister).expect("principal");
            let action = match args[5].as_str() {
                "create" => Action::Create {
                    goal: args[6].parse().expect("goal"),
                    duration: args[7].parse().expect("duration"),
                },
                "released" => Action::Released,
                "vote" => Action::Vote(match args[6].as_str() {
                    "released" => Choice::Released,
                    "not_released" => Choice::NotReleased,
                    other => panic!("unknown choice {other}"),
                }),
                other => panic!("unknown action {other}"),
            };
            auth::collection_message(chain, &canister.to_text(), &collection_id, &action)
        }
        // The message is text with newlines in it, so it travels by file.
        Some("sol-sign") => {
            let [keypair, message_file] = &args[2..] else {
                panic!("sol-sign <keypair.json> <message-file>");
            };
            use ed25519_dalek::Signer;
            let key = solana_key(keypair);
            let message = std::fs::read(message_file).expect("message file");
            hex::encode(key.sign(&message).to_bytes())
        }
        Some("sol-address") => {
            let [keypair] = &args[2..] else {
                panic!("sol-address <keypair.json>");
            };
            hex::encode(solana_key(keypair).verifying_key().to_bytes())
        }
        _ => panic!("unknown subcommand"),
    };
    // No trailing newline: the caller redirects this into the file that gets
    // signed, and one stray byte is a different message.
    print!("{out}");
}
