//! conditional-funding canister: collections, recipient signatures, per-collection
//! derived resolver keys, certified state (docs/game-spec.md).
//!
//! The update surface is frozen by the .did allowlist lint. Authorization is
//! a wallet signature, never a principal. The canister moves no money, reads
//! no external chains, keeps no registry of escrows or amounts; its clock
//! drives the logic crate's machine.

pub mod api;
pub mod auth;
pub mod certify;
pub mod sign;
pub mod weight;

use std::cell::RefCell;
use std::collections::BTreeSet;
use std::time::Duration;

use candid::{CandidType, Decode, Encode};
use conditional_funding_logic as logic;
use ic_stable_structures::memory_manager::{MemoryId, MemoryManager, VirtualMemory};
use ic_stable_structures::{DefaultMemoryImpl, StableBTreeMap, StableCell};
use serde::Deserialize;

/// One chain the game serves; baked from config/ at build time.
pub struct ChainSpec {
    pub id: &'static str,
    pub factory: &'static str,
    /// Cluster-scoped verdict domain, part of the signed message.
    pub domain: &'static str,
    /// The game's price tag: birth fields of every escrow it recognizes.
    /// An escrow born with a different fee derives a different salt and is
    /// simply never part of a collection.
    pub fee_bps: u16,
    pub fee_wallet: &'static str,
}

include!(concat!(env!("OUT_DIR"), "/profile.rs"));

pub(crate) type Memory = VirtualMemory<DefaultMemoryImpl>;

pub(crate) const COLLECTIONS_MEMORY: MemoryId = MemoryId::new(0);
pub(crate) const CROWN_INDEX_MEMORY: MemoryId = MemoryId::new(1);
pub(crate) const OPERATOR_WALLET_MEMORY: MemoryId = MemoryId::new(2);

/// The timer only backstops "time first" inside every step: a late tick can
/// delay a due transition, never corrupt it.
const TICK_INTERVAL: Duration = Duration::from_secs(30);

thread_local! {
    static MEMORY_MANAGER: RefCell<MemoryManager<DefaultMemoryImpl>> =
        RefCell::new(MemoryManager::init(DefaultMemoryImpl::default()));

    /// Stored candid bytes of CollectionRecord, keyed by the length-prefixed
    /// (chain, collection_id) pair.
    static COLLECTIONS: RefCell<StableBTreeMap<Vec<u8>, Vec<u8>, Memory>> =
        RefCell::new(StableBTreeMap::init(memory(COLLECTIONS_MEMORY)));

    /// (due time, collection key) of every undecided collection; heap index
    /// over stable truth, rebuilt on upgrade. Stale entries are harmless:
    /// processing a collection recomputes its real due time.
    static DUE: RefCell<BTreeSet<(u64, Vec<u8>)>> = const { RefCell::new(BTreeSet::new()) };

    /// Local-testing override of the crown-index principal; empty on real
    /// deploys, where the baked config value is the only authority.
    static CROWN_INDEX_OVERRIDE: RefCell<StableCell<Vec<u8>, Memory>> =
        RefCell::new(StableCell::init(memory(CROWN_INDEX_MEMORY), Vec::new()));

    /// Local-testing override of the operator wallet; empty on real deploys,
    /// where the baked config value is the only authority.
    static OPERATOR_WALLET_OVERRIDE: RefCell<StableCell<Vec<u8>, Memory>> =
        RefCell::new(StableCell::init(memory(OPERATOR_WALLET_MEMORY), Vec::new()));
}

pub(crate) fn crown_index() -> Option<candid::Principal> {
    CROWN_INDEX_OVERRIDE.with_borrow(|cell| weight::resolve(cell.get(), CROWN_INDEX))
}

/// The operator wallet: the override if set, else the baked config value.
/// `None` while neither pins one — then no operator refund exists.
pub(crate) fn operator_wallet() -> Option<[u8; 32]> {
    let stored = OPERATOR_WALLET_OVERRIDE.with_borrow(|cell| cell.get().clone());
    let bytes = if stored.is_empty() {
        bs58::decode(OPERATOR_WALLET).into_vec().ok()?
    } else {
        stored
    };
    bytes.try_into().ok()
}

pub(crate) fn memory(id: MemoryId) -> Memory {
    MEMORY_MANAGER.with_borrow(|manager| manager.get(id))
}

// ---- records ---------------------------------------------------------------

/// Candid mirror of logic::State; conversion at the boundary, like every
/// foreign type (the logic crate knows no candid).
#[derive(CandidType, Deserialize, Clone, Debug, PartialEq, Eq)]
pub enum StateView {
    #[serde(rename = "funding")]
    Funding,
    #[serde(rename = "voting")]
    Voting { started_at: u64 },
    #[serde(rename = "decided")]
    Decided { outcome: OutcomeView },
}

#[derive(CandidType, Deserialize, Clone, Copy, Debug, PartialEq, Eq)]
pub enum OutcomeView {
    #[serde(rename = "settle")]
    Settle,
    #[serde(rename = "refund")]
    Refund,
}

#[derive(CandidType, Deserialize, Clone, Copy, Debug, PartialEq, Eq)]
pub enum ChoiceView {
    #[serde(rename = "released")]
    Released,
    #[serde(rename = "not_released")]
    NotReleased,
}

#[derive(CandidType, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct VoteView {
    pub voter: serde_bytes::ByteBuf,
    pub choice: ChoiceView,
    pub weight: u128,
}

/// The whole stored truth about one collection. `data` of `get_collection`
/// returns the exact candid bytes of this record; the witness hash pins them.
#[derive(CandidType, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct CollectionRecord {
    pub chain: String,
    pub collection_id: serde_bytes::ByteBuf,
    pub recipient: serde_bytes::ByteBuf,
    pub recipient_nonce: u64,
    /// Display value only: enters no transition, no check, no payout
    /// (game-spec §9).
    pub goal: u64,
    /// The collection's own resolver: the Ed25519 pubkey of the threshold
    /// key at derivation path [collection_id]. Escrows are born with it;
    /// membership is this field (game-spec §2).
    pub resolver: serde_bytes::ByteBuf,
    pub created_at: u64,
    pub duration: u64,
    pub voting_period: u64,
    /// Ten-thousandths of the weighted "yes" the verdict must strictly
    /// exceed; snapshot of the profile at birth.
    pub approval_threshold: u16,
    pub quorum_weight: u128,
    pub state: StateView,
    pub votes: Vec<VoteView>,
    /// Set exactly when the refund verdict was forced by the platform
    /// operator (game-spec §11) — the censorship move, attributed forever.
    /// `None` on every other path to a verdict.
    pub operator_refunded_at: Option<u64>,
}

pub(crate) fn state_to_view(state: &logic::State) -> StateView {
    match state {
        logic::State::Funding => StateView::Funding,
        logic::State::Voting { started_at } => StateView::Voting {
            started_at: *started_at,
        },
        logic::State::Decided { outcome } => StateView::Decided {
            outcome: match outcome {
                logic::Outcome::Settle => OutcomeView::Settle,
                logic::Outcome::Refund => OutcomeView::Refund,
            },
        },
    }
}

fn state_from_view(view: &StateView) -> logic::State {
    match view {
        StateView::Funding => logic::State::Funding,
        StateView::Voting { started_at } => logic::State::Voting {
            started_at: *started_at,
        },
        StateView::Decided { outcome } => logic::State::Decided {
            outcome: match outcome {
                OutcomeView::Settle => logic::Outcome::Settle,
                OutcomeView::Refund => logic::Outcome::Refund,
            },
        },
    }
}

impl CollectionRecord {
    pub(crate) fn to_logic(&self) -> logic::Collection {
        logic::Collection {
            created_at: self.created_at,
            duration: self.duration,
            voting_period: self.voting_period,
            approval_threshold: self.approval_threshold,
            quorum_weight: self.quorum_weight,
            state: state_from_view(&self.state),
            votes: self
                .votes
                .iter()
                .map(|vote| logic::Vote {
                    voter: logic::Voter(vote.voter.to_vec()),
                    choice: match vote.choice {
                        ChoiceView::Released => logic::Choice::Released,
                        ChoiceView::NotReleased => logic::Choice::NotReleased,
                    },
                    weight: vote.weight,
                })
                .collect(),
        }
    }

    pub(crate) fn absorb(&mut self, collection: &logic::Collection) {
        self.state = state_to_view(&collection.state);
        self.votes = collection
            .votes
            .iter()
            .map(|vote| VoteView {
                voter: serde_bytes::ByteBuf::from(vote.voter.0.clone()),
                choice: match vote.choice {
                    logic::Choice::Released => ChoiceView::Released,
                    logic::Choice::NotReleased => ChoiceView::NotReleased,
                },
                weight: vote.weight,
            })
            .collect();
    }
}

// ---- storage ---------------------------------------------------------------

/// The certified-tree key of a collection: lp(chain) ‖ lp(collection_id),
/// u32 le length prefixes. Public — a witness verifier must rebuild it.
pub fn collection_key(chain: &str, collection_id: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    for part in [chain.as_bytes(), collection_id] {
        out.extend((part.len() as u32).to_le_bytes());
        out.extend_from_slice(part);
    }
    out
}

pub(crate) fn collection_exists(key: &[u8]) -> bool {
    COLLECTIONS.with_borrow(|collections| collections.contains_key(&key.to_vec()))
}

pub(crate) fn load_collection_bytes(key: &[u8]) -> Option<Vec<u8>> {
    COLLECTIONS.with_borrow(|collections| collections.get(&key.to_vec()))
}

pub(crate) fn load_collection(key: &[u8]) -> Option<CollectionRecord> {
    load_collection_bytes(key).map(|bytes| decode_collection(&bytes))
}

fn decode_collection(bytes: &[u8]) -> CollectionRecord {
    match Decode!(bytes, CollectionRecord) {
        Ok(record) => record,
        Err(_) => ic_cdk::trap("stable collections: undecodable record"),
    }
}

/// Persists a record, refreshes the certified tree and the due index.
/// The single write path: every collection mutation ends here.
pub(crate) fn save_collection(record: &CollectionRecord) {
    let key = collection_key(&record.chain, &record.collection_id);
    let bytes = match Encode!(record) {
        Ok(bytes) => bytes,
        Err(_) => ic_cdk::trap("collection record: encode failed"),
    };
    COLLECTIONS.with_borrow_mut(|collections| collections.insert(key.clone(), bytes.clone()));
    certify::upsert(&key, &bytes);
    if let Some(due) = due_of(record) {
        DUE.with_borrow_mut(|set| set.insert((due, key)));
    }
}

fn due_of(record: &CollectionRecord) -> Option<u64> {
    match record.state {
        StateView::Funding => Some(record.created_at.saturating_add(record.duration)),
        StateView::Voting { started_at } => Some(started_at.saturating_add(record.voting_period)),
        StateView::Decided { .. } => None,
    }
}

pub(crate) fn collections_of_km(chain: &str, recipient: &[u8]) -> Vec<Vec<u8>> {
    COLLECTIONS.with_borrow(|collections| {
        collections
            .iter()
            .map(|entry| decode_collection(&entry.value()))
            .filter(|record| record.chain == chain && record.recipient.as_slice() == recipient)
            .map(|record| record.collection_id.to_vec())
            .collect()
    })
}

// ---- time ------------------------------------------------------------------

pub(crate) fn now_seconds() -> u64 {
    ic_cdk::api::time() / 1_000_000_000
}

/// How many due collections one timer tick processes before yielding. Bounds
/// a single message's work so a burst of simultaneous deadlines — e.g. many
/// collections created with the same short `duration` — cannot exceed the
/// instruction limit and trap the tick into an endless retry of the same
/// oversized batch. Each processed entry becomes `Decided` (terminal, out of
/// the index), so progress is monotonic and the remainder drains next tick.
const MAX_DUE_PER_TICK: usize = 50;

/// Applies due time transitions to at most `MAX_DUE_PER_TICK` collections
/// whose due moment has passed. Saving re-inserts the collection's next due
/// time, so an expiring funding window and an ending voting window are
/// handled alike. Returns `true` if due entries remain past the cap.
fn process_due(now: u64) -> bool {
    for _ in 0..MAX_DUE_PER_TICK {
        let entry = DUE.with_borrow(|set| set.first().cloned());
        let Some((due, key)) = entry else {
            return false;
        };
        if due > now {
            return false;
        }
        DUE.with_borrow_mut(|set| set.remove(&(due, key.clone())));
        let Some(mut record) = load_collection(&key) else {
            continue;
        };
        let mut collection = record.to_logic();
        // On success the state advances and is re-saved. A failed tick (only
        // an unreachable arithmetic overflow) leaves the record untouched and
        // out of the due index — never re-inserting a past-due entry that
        // would spin this loop.
        if logic::step(&mut collection, logic::Action::Tick, now).is_ok() {
            record.absorb(&collection);
            save_collection(&record);
        }
    }
    // Hit the cap: report whether the next entry is still due now.
    DUE.with_borrow(|set| set.first().is_some_and(|(due, _)| *due <= now))
}

fn schedule_tick(delay: Duration) {
    let now = ic_cdk::api::time();
    ic_cdk::api::global_timer_set(now.saturating_add(delay.as_nanos() as u64));
}

// ---- lifecycle ---------------------------------------------------------------

/// Local-testing overrides, for replicas where the real crown-index does not
/// exist. Forbidden on mainnet: there the baked config is the only truth.
#[derive(CandidType, Deserialize)]
pub struct Overrides {
    pub crown_index: Option<candid::Principal>,
    pub operator_wallet: Option<serde_bytes::ByteBuf>,
}

#[ic_cdk::init]
fn init(overrides: Option<Overrides>) {
    if let Err(error) = auth::validate_config() {
        ic_cdk::trap(error.text());
    }
    if let Some(overrides) = overrides {
        if PROFILE == "mainnet" {
            ic_cdk::trap("mainnet profile: overrides are forbidden");
        }
        if let Some(principal) = overrides.crown_index {
            CROWN_INDEX_OVERRIDE.with_borrow_mut(|cell| cell.set(principal.as_slice().to_vec()));
        }
        if let Some(wallet) = overrides.operator_wallet {
            if wallet.len() != 32 {
                ic_cdk::trap("operator wallet override: not 32 bytes");
            }
            OPERATOR_WALLET_OVERRIDE.with_borrow_mut(|cell| cell.set(wallet.into_vec()));
        }
    }
    certify::recertify();
    schedule_tick(Duration::from_secs(1));
}

#[ic_cdk::post_upgrade]
fn post_upgrade() {
    if let Err(error) = auth::validate_config() {
        ic_cdk::trap(error.text());
    }
    certify::rebuild(COLLECTIONS.with_borrow(|collections| {
        collections
            .iter()
            .map(|entry| (entry.key().clone(), entry.value().clone()))
            .collect::<Vec<_>>()
            .into_iter()
    }));
    COLLECTIONS.with_borrow(|collections| {
        for entry in collections.iter() {
            let record = decode_collection(&entry.value());
            if let Some(due) = due_of(&record) {
                DUE.with_borrow_mut(|set| {
                    set.insert((due, entry.key().clone()));
                });
            }
        }
    });
    schedule_tick(Duration::from_secs(1));
}

#[cfg_attr(target_family = "wasm", unsafe(export_name = "canister_global_timer"))]
#[allow(dead_code)]
fn global_timer() {
    // Re-arm first: a trap inside processing must not stop the schedule. When
    // the per-tick cap left due work behind, drain it on a near-immediate tick
    // instead of waiting the full interval (the later set wins).
    schedule_tick(TICK_INTERVAL);
    if process_due(now_seconds()) {
        schedule_tick(Duration::from_secs(1));
    }
}
