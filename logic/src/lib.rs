//! conditional-funding-logic: the pure state machine of the game.
//!
//! Zero dependencies, no I/O, no clock — time arrives as an argument.
//! Addresses are opaque bytes; this crate knows nothing about chains,
//! cryptography or the canister hosting it (docs/game-spec.md §4, §8).

#![forbid(unsafe_code)]
#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::arithmetic_side_effects,
    clippy::indexing_slicing
)]

pub mod collection;
pub mod verdict;
pub mod vote;

pub use collection::{
    Action, Collection, CreateError, LOGIC_VERSION, MAX_DURATION, MIN_DURATION, Profile, State,
    StepError, create, step,
};
pub use verdict::{
    APPROVAL_THRESHOLD_SCALE, MIN_APPROVAL_THRESHOLD, Outcome, VerdictError, VerdictParams, verdict,
};
pub use vote::{Choice, MIN_VOTE_WEIGHT, Vote, Voter};
