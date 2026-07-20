//! The collection state machine: one diagram, time first (docs/game-spec.md §4).
//!
//! Every `step` applies due time transitions before the action, so a late
//! canister timer can never let an action sneak past an expired clock.
//! `Tick` is the identity action: pure time, nothing else. A failed action
//! therefore still applies due time transitions — the caller relies on it.
//!
//! `goal` and `recipient_nonce` do not live here: they enter no transition, no
//! check and no payout — they are canister metadata (game-spec §9).

use crate::verdict::{
    APPROVAL_THRESHOLD_SCALE, MIN_APPROVAL_THRESHOLD, Outcome, VerdictParams, verdict,
};
use crate::vote::{MIN_VOTE_WEIGHT, Vote};

/// Version of the game rules. Bumped only by a conscious change to the
/// machine or the verdict rule; the canister reports it via query.
pub const LOGIC_VERSION: u32 = 2;

/// All times are unix seconds; time is always an argument, never a syscall.
/// The recipient's window to press "ready" runs from creation.
pub const MIN_DURATION: u64 = 60; // 1 minute
pub const MAX_DURATION: u64 = 7_776_000; // 90 days

/// The profile values a collection snapshots at birth (docs/game-spec.md §9).
/// Changing the profile never touches collections already created.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Profile {
    pub voting_period: u64,
    pub approval_threshold: u16,
    pub quorum_weight: u128,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum State {
    Funding,
    Voting { started_at: u64 },
    Decided { outcome: Outcome },
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Collection {
    pub created_at: u64,
    pub duration: u64,
    /// Snapshot of the profile at birth; a collection carries its own
    /// clock and verdict rules forever.
    pub voting_period: u64,
    pub approval_threshold: u16,
    pub quorum_weight: u128,
    pub state: State,
    /// Non-empty only from VOTING on; published forever after the verdict.
    pub votes: Vec<Vote>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Action {
    /// The recipient claims the release; voting starts. Not a payout button.
    Ready,
    /// The recipient aborts their own collection early: refund for everyone
    /// without waiting out the duration. FUNDING only — "ready" hands
    /// the work to the vote and closes this door.
    RecipientCancel,
    /// A reputation holder votes.
    Vote(Vote),
    /// The platform operator forces the refund verdict — the censorship
    /// move. Its only power is returning the donors' own money:
    /// allowed from any state the clock has not yet decided, never out of
    /// Decided.
    OperatorRefund,
    /// Pure time: due transitions only.
    Tick,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CreateError {
    DurationOutOfRange,
    ThresholdOutOfRange,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StepError {
    /// The transition is not drawn on the diagram (or the clock closed it).
    InvalidTransition,
    WeightBelowThreshold,
    DuplicateVoter,
    Overflow,
}

/// Validates the recipient's handles against the rules and births the collection
/// in FUNDING. On `Err` no collection exists.
pub fn create(now: u64, profile: &Profile, duration: u64) -> Result<Collection, CreateError> {
    if !(MIN_DURATION..=MAX_DURATION).contains(&duration) {
        return Err(CreateError::DurationOutOfRange);
    }
    if !(MIN_APPROVAL_THRESHOLD..APPROVAL_THRESHOLD_SCALE).contains(&profile.approval_threshold) {
        return Err(CreateError::ThresholdOutOfRange);
    }
    Ok(Collection {
        created_at: now,
        duration,
        voting_period: profile.voting_period,
        approval_threshold: profile.approval_threshold,
        quorum_weight: profile.quorum_weight,
        state: State::Funding,
        votes: Vec::new(),
    })
}

/// Applies one action at time `now`. Due time transitions happen first and
/// persist even when the action itself fails; `Decided` is absorbing.
pub fn step(collection: &mut Collection, action: Action, now: u64) -> Result<(), StepError> {
    advance(collection, now)?;
    let next = match (collection.state.clone(), action) {
        (State::Funding, Action::Ready) => Some(State::Voting { started_at: now }),
        (State::Funding, Action::RecipientCancel)
        | (State::Funding, Action::OperatorRefund)
        | (State::Voting { .. }, Action::OperatorRefund) => Some(State::Decided {
            outcome: Outcome::Refund,
        }),
        (State::Voting { .. }, Action::Vote(vote)) => {
            if vote.weight < MIN_VOTE_WEIGHT {
                return Err(StepError::WeightBelowThreshold);
            }
            if collection.votes.iter().any(|v| v.voter == vote.voter) {
                return Err(StepError::DuplicateVoter);
            }
            collection.votes.push(vote);
            None
        }
        (State::Funding, Action::Tick)
        | (State::Voting { .. }, Action::Tick)
        | (State::Decided { .. }, Action::Tick) => None,
        // Everything not drawn on the diagram (docs/game-spec.md §4).
        (State::Funding, Action::Vote(_))
        | (State::Voting { .. }, Action::Ready)
        | (State::Voting { .. }, Action::RecipientCancel)
        | (State::Decided { .. }, Action::Ready)
        | (State::Decided { .. }, Action::Vote(_))
        | (State::Decided { .. }, Action::RecipientCancel)
        | (State::Decided { .. }, Action::OperatorRefund) => {
            return Err(StepError::InvalidTransition);
        }
    };
    if let Some(state) = next {
        collection.state = state;
    }
    Ok(())
}

/// Due time transitions: expiry of the recipient's window refunds, the end of the
/// voting period tallies the verdict. `Decided` never changes again.
fn advance(collection: &mut Collection, now: u64) -> Result<(), StepError> {
    match collection.state.clone() {
        State::Funding => {
            let expiry = collection
                .created_at
                .checked_add(collection.duration)
                .ok_or(StepError::Overflow)?;
            if now >= expiry {
                collection.state = State::Decided {
                    outcome: Outcome::Refund,
                };
            }
            Ok(())
        }
        State::Voting { started_at } => {
            let end = started_at
                .checked_add(collection.voting_period)
                .ok_or(StepError::Overflow)?;
            if now >= end {
                let params = VerdictParams {
                    approval_threshold: collection.approval_threshold,
                    quorum_weight: collection.quorum_weight,
                };
                // Infallible: a Voting collection always finalizes at period
                // end — even an overflowing tally decides (Refund), never
                // strands (verdict.rs).
                let outcome = verdict(&collection.votes, &params);
                collection.state = State::Decided { outcome };
            }
            Ok(())
        }
        State::Decided { .. } => Ok(()),
    }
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
    use proptest::prelude::*;

    use super::*;
    use crate::vote::{Choice, Voter};

    const T0: u64 = 1_700_000_000;
    const DURATION: u64 = 86_400; // 1 day
    const VOTING_PERIOD: u64 = 3_600;

    fn profile() -> Profile {
        Profile {
            voting_period: VOTING_PERIOD,
            approval_threshold: 5_000,
            quorum_weight: 100_000,
        }
    }

    fn collection() -> Collection {
        create(T0, &profile(), DURATION).unwrap()
    }

    fn vote(voter: u8, choice: Choice, weight: u128) -> Vote {
        Vote {
            voter: Voter(vec![voter]),
            choice,
            weight,
        }
    }

    /// An arbitrary action paired with an offset from T0, so sequences can
    /// hit every state of the machine.
    fn actions() -> impl Strategy<Value = Vec<(Action, u64)>> {
        proptest::collection::vec(
            (
                prop_oneof![
                    Just(ActionKind::Ready),
                    Just(ActionKind::Vote),
                    Just(ActionKind::RecipientCancel),
                    Just(ActionKind::OperatorRefund),
                    Just(ActionKind::Tick),
                ],
                any::<u8>(),
                any::<bool>(),
                MIN_VOTE_WEIGHT..=u128::from(u64::MAX),
                0u64..=(DURATION + VOTING_PERIOD) * 2,
            ),
            0..24,
        )
        .prop_map(|entries| {
            entries
                .into_iter()
                .map(|(kind, voter, done, weight, offset)| {
                    let action = match kind {
                        ActionKind::Ready => Action::Ready,
                        ActionKind::Vote => {
                            let choice = if done { Choice::Done } else { Choice::NotDone };
                            Action::Vote(vote(voter, choice, weight))
                        }
                        ActionKind::RecipientCancel => Action::RecipientCancel,
                        ActionKind::OperatorRefund => Action::OperatorRefund,
                        ActionKind::Tick => Action::Tick,
                    };
                    (action, T0 + offset)
                })
                .collect()
        })
    }

    #[derive(Clone, Copy, Debug)]
    enum ActionKind {
        Ready,
        Vote,
        RecipientCancel,
        OperatorRefund,
        Tick,
    }

    // --- creation -----------------------------------------------------

    #[test]
    fn create_validates_duration() {
        assert_eq!(
            create(T0, &profile(), MIN_DURATION - 1),
            Err(CreateError::DurationOutOfRange)
        );
        assert_eq!(
            create(T0, &profile(), MAX_DURATION + 1),
            Err(CreateError::DurationOutOfRange)
        );
        assert!(create(T0, &profile(), MIN_DURATION).is_ok());
        assert!(create(T0, &profile(), MAX_DURATION).is_ok());
    }

    #[test]
    fn create_validates_threshold() {
        for bad in [0, MIN_APPROVAL_THRESHOLD - 1, APPROVAL_THRESHOLD_SCALE] {
            let profile = Profile {
                approval_threshold: bad,
                ..profile()
            };
            assert_eq!(
                create(T0, &profile, DURATION),
                Err(CreateError::ThresholdOutOfRange)
            );
        }
    }

    #[test]
    fn collection_snapshots_profile() {
        let c = collection();
        assert_eq!(c.voting_period, VOTING_PERIOD);
        assert_eq!(c.approval_threshold, 5_000);
        assert_eq!(c.quorum_weight, 100_000);
        assert_eq!(c.state, State::Funding);
        assert!(c.votes.is_empty());
    }

    // --- the drawn diagram ---------------------------------------------

    #[test]
    fn recipient_cancel_refunds_funding_only() {
        // The recipient releases everyone early…
        let mut c = collection();
        step(&mut c, Action::RecipientCancel, T0 + 1).unwrap();
        assert_eq!(
            c.state,
            State::Decided {
                outcome: Outcome::Refund
            }
        );

        // …but "ready" hands the work to the vote and closes this door.
        let mut c = collection();
        step(&mut c, Action::Ready, T0 + 1).unwrap();
        assert_eq!(
            step(&mut c, Action::RecipientCancel, T0 + 2),
            Err(StepError::InvalidTransition)
        );
        assert_eq!(c.state, State::Voting { started_at: T0 + 1 });
    }

    #[test]
    fn operator_refund_refunds_every_live_state() {
        // FUNDING and VOTING both collapse to Refund; recorded votes stay
        // published.
        let mut c = collection();
        step(&mut c, Action::OperatorRefund, T0 + 1).unwrap();
        assert_eq!(
            c.state,
            State::Decided {
                outcome: Outcome::Refund
            }
        );

        let mut c = collection();
        step(&mut c, Action::Ready, T0 + 1).unwrap();
        step(
            &mut c,
            Action::Vote(vote(0, Choice::Done, MIN_VOTE_WEIGHT)),
            T0 + 2,
        )
        .unwrap();
        step(&mut c, Action::OperatorRefund, T0 + 3).unwrap();
        assert_eq!(
            c.state,
            State::Decided {
                outcome: Outcome::Refund
            }
        );
        assert_eq!(c.votes.len(), 1);
    }

    #[test]
    fn operator_refund_never_beats_the_clock() {
        // A voting window that already ended tallies first; the operator
        // cannot flip the tallied settle.
        let mut c = collection();
        step(&mut c, Action::Ready, T0 + 1).unwrap();
        step(&mut c, Action::Vote(vote(0, Choice::Done, 200_000)), T0 + 2).unwrap();
        let end = T0 + 1 + VOTING_PERIOD;
        assert_eq!(
            step(&mut c, Action::OperatorRefund, end),
            Err(StepError::InvalidTransition)
        );
        assert_eq!(
            c.state,
            State::Decided {
                outcome: Outcome::Settle
            }
        );
    }

    #[test]
    fn ready_opens_voting() {
        let mut c = collection();
        step(&mut c, Action::Ready, T0 + 1).unwrap();
        assert_eq!(c.state, State::Voting { started_at: T0 + 1 });
    }

    #[test]
    fn ready_works_until_the_last_second() {
        let mut c = collection();
        step(&mut c, Action::Ready, T0 + DURATION - 1).unwrap();
        assert!(matches!(c.state, State::Voting { .. }));
    }

    #[test]
    fn expiry_without_release_refunds() {
        let mut c = collection();
        step(&mut c, Action::Tick, T0 + DURATION).unwrap();
        assert_eq!(
            c.state,
            State::Decided {
                outcome: Outcome::Refund
            }
        );
    }

    #[test]
    fn ready_after_expiry_is_rejected_and_refunds() {
        let mut c = collection();
        assert_eq!(
            step(&mut c, Action::Ready, T0 + DURATION),
            Err(StepError::InvalidTransition)
        );
        // The due time transition persisted even though the action failed.
        assert_eq!(
            c.state,
            State::Decided {
                outcome: Outcome::Refund
            }
        );
    }

    #[test]
    fn voting_tallies_at_period_end() {
        let mut c = collection();
        step(&mut c, Action::Ready, T0 + 1).unwrap();
        step(&mut c, Action::Vote(vote(0, Choice::Done, 200_000)), T0 + 2).unwrap();
        step(&mut c, Action::Tick, T0 + 1 + VOTING_PERIOD).unwrap();
        assert_eq!(
            c.state,
            State::Decided {
                outcome: Outcome::Settle
            }
        );
    }

    #[test]
    fn empty_voting_refunds() {
        let mut c = collection();
        step(&mut c, Action::Ready, T0 + 1).unwrap();
        step(&mut c, Action::Tick, T0 + 1 + VOTING_PERIOD).unwrap();
        assert_eq!(
            c.state,
            State::Decided {
                outcome: Outcome::Refund
            }
        );
    }

    // --- votes ----------------------------------------------------------

    #[test]
    fn vote_below_weight_threshold_is_rejected() {
        let mut c = collection();
        step(&mut c, Action::Ready, T0 + 1).unwrap();
        assert_eq!(
            step(
                &mut c,
                Action::Vote(vote(0, Choice::Done, MIN_VOTE_WEIGHT - 1)),
                T0 + 2,
            ),
            Err(StepError::WeightBelowThreshold)
        );
        assert!(c.votes.is_empty());
    }

    #[test]
    fn duplicate_voter_is_rejected_and_counts_once() {
        let mut c = collection();
        step(&mut c, Action::Ready, T0 + 1).unwrap();
        step(&mut c, Action::Vote(vote(0, Choice::Done, 200_000)), T0 + 2).unwrap();
        assert_eq!(
            step(
                &mut c,
                Action::Vote(vote(0, Choice::NotDone, 900_000)),
                T0 + 3,
            ),
            Err(StepError::DuplicateVoter)
        );
        assert_eq!(c.votes.len(), 1);
        assert_eq!(c.votes[0], vote(0, Choice::Done, 200_000));
    }

    // --- unrepresentable clocks -------------------------------------------

    /// A funding window whose end does not fit u64 must error, not wrap. If
    /// the add ever stopped being checked, the expiry would wrap to a moment
    /// already past and the collection would be refunded on the spot — the
    /// donors' money released by an arithmetic accident.
    #[test]
    fn funding_expiry_overflow_errors_and_moves_nothing() {
        let mut c = Collection {
            created_at: u64::MAX,
            duration: DURATION,
            ..collection()
        };
        assert_eq!(step(&mut c, Action::Tick, T0), Err(StepError::Overflow));
        assert_eq!(c.state, State::Funding);
        // The clock is computed before the action, so the action dies with
        // it: no transition sneaks past an unrepresentable deadline.
        assert_eq!(step(&mut c, Action::Ready, T0), Err(StepError::Overflow));
        assert_eq!(c.state, State::Funding);
    }

    /// Same for the voting window: an unrepresentable end must not wrap into
    /// the past and tally a verdict nobody's votes had time to reach.
    #[test]
    fn voting_end_overflow_errors_and_tallies_nothing() {
        let mut c = Collection {
            state: State::Voting {
                started_at: u64::MAX,
            },
            ..collection()
        };
        assert_eq!(step(&mut c, Action::Tick, T0), Err(StepError::Overflow));
        assert_eq!(
            c.state,
            State::Voting {
                started_at: u64::MAX
            }
        );
        // The vote is refused too: the window's end is unknown, so nothing
        // may be recorded inside it.
        assert_eq!(
            step(&mut c, Action::Vote(vote(0, Choice::Done, 200_000)), T0 + 2),
            Err(StepError::Overflow)
        );
        assert!(c.votes.is_empty());
    }

    #[test]
    fn vote_at_period_end_is_too_late() {
        let mut c = collection();
        step(&mut c, Action::Ready, T0 + 1).unwrap();
        assert_eq!(
            step(
                &mut c,
                Action::Vote(vote(0, Choice::Done, 200_000)),
                T0 + 1 + VOTING_PERIOD,
            ),
            Err(StepError::InvalidTransition)
        );
        // The tally happened first: silence refunds.
        assert_eq!(
            c.state,
            State::Decided {
                outcome: Outcome::Refund
            }
        );
    }

    // --- property tests --------------------------------------------------

    proptest! {
        // Unreachability: actions not drawn for the current state always
        // error and never mutate anything but due time transitions.
        #[test]
        fn undrawn_transitions_are_unreachable(seq in actions()) {
            let mut c = collection();
            for (action, now) in seq {
                let before = c.clone();
                let result = step(&mut c, action.clone(), now);
                // The diagram, restated independently of `step` (wildcards
                // are fine here: the machine itself matches exhaustively).
                let drawn = match (&before.state, &action) {
                    (State::Funding, Action::Ready)
                    | (State::Funding, Action::RecipientCancel)
                    | (State::Funding, Action::OperatorRefund) => now < T0 + DURATION,
                    (State::Voting { .. }, Action::Vote(_))
                    | (State::Voting { .. }, Action::OperatorRefund) => true,
                    (_, Action::Tick) => true,
                    _ => false,
                };
                if result.is_ok() {
                    prop_assert!(drawn, "undrawn transition accepted: {action:?}");
                } else {
                    // A failed action may still have advanced the clock,
                    // but never touches the vote record.
                    prop_assert_eq!(&c.votes, &before.votes);
                }
            }
        }

        // Verdict uniqueness: once Decided, no sequence of actions changes
        // the state or the votes.
        #[test]
        fn decided_is_absorbing(seq in actions(), release_first in any::<bool>()) {
            let mut c = collection();
            if release_first {
                step(&mut c, Action::Ready, T0 + 1).unwrap();
                step(&mut c, Action::Tick, T0 + 1 + VOTING_PERIOD).unwrap();
            } else {
                step(&mut c, Action::Tick, T0 + DURATION).unwrap();
            }
            let decided = c.clone();
            let is_decided = matches!(c.state, State::Decided { .. });
            prop_assert!(is_decided, "setup did not reach a verdict");
            for (action, now) in seq {
                let _ = step(&mut c, action, now);
                prop_assert_eq!(&c, &decided);
            }
        }

        // Time: after expiry the release is impossible for any input, and
        // the refund it decided never reverts — even if clocks jump back.
        #[test]
        fn expiry_is_irreversible(offsets in proptest::collection::vec(0u64..=DURATION * 3, 0..16)) {
            let mut c = collection();
            step(&mut c, Action::Tick, T0 + DURATION).unwrap();
            for offset in offsets {
                let _ = step(&mut c, Action::Ready, T0 + offset);
                prop_assert_eq!(
                    &c.state,
                    &State::Decided { outcome: Outcome::Refund }
                );
            }
        }

        // Determinism: one sequence of (action, now) gives one state.
        #[test]
        fn step_is_deterministic(seq in actions()) {
            let mut a = collection();
            let mut b = collection();
            for (action, now) in seq {
                let ra = step(&mut a, action.clone(), now);
                let rb = step(&mut b, action, now);
                prop_assert_eq!(ra, rb);
                prop_assert_eq!(&a, &b);
            }
        }

        // The tally at the end of voting equals the standalone verdict rule
        // over the recorded votes.
        #[test]
        fn tally_matches_verdict(seq in actions()) {
            let mut c = collection();
            step(&mut c, Action::Ready, T0 + 1).unwrap();
            for (action, now) in seq {
                if let Action::Vote(_) = &action {
                    let _ = step(&mut c, action, now.min(T0 + VOTING_PERIOD));
                }
            }
            let votes = c.votes.clone();
            step(&mut c, Action::Tick, T0 + 1 + VOTING_PERIOD).unwrap();
            if let State::Decided { outcome } = c.state {
                let params = VerdictParams {
                    approval_threshold: c.approval_threshold,
                    quorum_weight: c.quorum_weight,
                };
                prop_assert_eq!(outcome, verdict(&votes, &params));
            } else {
                prop_assert!(false, "voting did not tally");
            }
        }
    }

    #[test]
    fn logic_version_is_pinned() {
        assert_eq!(LOGIC_VERSION, 2);
    }
}
