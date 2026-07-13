//! The verdict rule: a weighted approval threshold under an absolute quorum,
//! silence refunds (docs/game-spec.md §8).

use crate::vote::{Choice, Vote};

/// The two paths fixed at every escrow's birth. The canister maps them to
/// the shape's outcome indices; this crate knows no contracts.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Outcome {
    Settle,
    Refund,
}

/// Denominator of `approval_threshold` and its exclusive upper bound:
/// a threshold of the full scale could never be strictly exceeded.
pub const APPROVAL_THRESHOLD_SCALE: u16 = 10_000;

/// Inclusive lower bound of `approval_threshold`: anything below a strict
/// majority would let a weighted minority move other people's money.
pub const MIN_APPROVAL_THRESHOLD: u16 = 5_000;

/// Profile values a collection carries from birth (docs/game-spec.md §9).
/// `quorum_weight` is an absolute weight: the canister is blind and cannot
/// express a fraction of the raised total.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct VerdictParams {
    pub approval_threshold: u16,
    pub quorum_weight: u128,
}

/// The only failure the rule can produce: a u128 total would overflow.
/// An error is a value here, never a panic.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum VerdictError {
    Overflow,
}

/// `Settle` iff the turnout reaches the quorum and the weighted "released"
/// share strictly exceeds the threshold:
///
/// `yes + no >= quorum_weight` and `yes * SCALE > approval_threshold * (yes + no)`.
///
/// Everything else — a tie, a missed quorum, an empty vote — refunds:
/// silence does not move other people's money.
pub fn verdict(votes: &[Vote], params: &VerdictParams) -> Result<Outcome, VerdictError> {
    let mut yes: u128 = 0;
    let mut no: u128 = 0;
    for vote in votes {
        let total = match vote.choice {
            Choice::Released => &mut yes,
            Choice::NotReleased => &mut no,
        };
        *total = total
            .checked_add(vote.weight)
            .ok_or(VerdictError::Overflow)?;
    }
    let turnout = yes.checked_add(no).ok_or(VerdictError::Overflow)?;
    if turnout < params.quorum_weight {
        return Ok(Outcome::Refund);
    }
    let share = yes
        .checked_mul(u128::from(APPROVAL_THRESHOLD_SCALE))
        .ok_or(VerdictError::Overflow)?;
    let bar = u128::from(params.approval_threshold)
        .checked_mul(turnout)
        .ok_or(VerdictError::Overflow)?;
    Ok(if share > bar {
        Outcome::Settle
    } else {
        Outcome::Refund
    })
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
    use crate::vote::Voter;

    fn vote(voter: u8, choice: Choice, weight: u128) -> Vote {
        Vote {
            voter: Voter(vec![voter]),
            choice,
            weight,
        }
    }

    fn majority() -> VerdictParams {
        VerdictParams {
            approval_threshold: 5_000,
            quorum_weight: 100_000,
        }
    }

    /// Unique voters by construction; weights bounded so honest sums fit.
    fn votes() -> impl Strategy<Value = Vec<Vote>> {
        proptest::collection::vec((any::<bool>(), 0u128..=u128::from(u64::MAX)), 0..32).prop_map(
            |entries| {
                entries
                    .into_iter()
                    .enumerate()
                    .map(|(i, (released, weight))| {
                        let choice = if released {
                            Choice::Released
                        } else {
                            Choice::NotReleased
                        };
                        vote(i as u8, choice, weight)
                    })
                    .collect()
            },
        )
    }

    fn params() -> impl Strategy<Value = VerdictParams> {
        (
            MIN_APPROVAL_THRESHOLD..APPROVAL_THRESHOLD_SCALE,
            0u128..=u128::from(u64::MAX),
        )
            .prop_map(|(approval_threshold, quorum_weight)| VerdictParams {
                approval_threshold,
                quorum_weight,
            })
    }

    proptest! {
        // Threshold and quorum: the verdict is exactly the recount formula.
        #[test]
        fn verdict_equals_recount(vs in votes(), ps in params()) {
            let yes: u128 = vs
                .iter()
                .filter(|v| v.choice == Choice::Released)
                .map(|v| v.weight)
                .sum();
            let no: u128 = vs
                .iter()
                .filter(|v| v.choice == Choice::NotReleased)
                .map(|v| v.weight)
                .sum();
            let turnout = yes + no;
            let expected = if turnout >= ps.quorum_weight
                && yes * u128::from(APPROVAL_THRESHOLD_SCALE)
                    > u128::from(ps.approval_threshold) * turnout
            {
                Outcome::Settle
            } else {
                Outcome::Refund
            };
            prop_assert_eq!(verdict(&vs, &ps).unwrap(), expected);
        }

        // Determinism: same votes and params, same verdict.
        #[test]
        fn verdict_is_deterministic(vs in votes(), ps in params()) {
            prop_assert_eq!(verdict(&vs, &ps), verdict(&vs, &ps));
        }

        // Below the quorum nothing settles, whatever the split.
        #[test]
        fn below_quorum_refunds(vs in votes(), threshold in MIN_APPROVAL_THRESHOLD..APPROVAL_THRESHOLD_SCALE) {
            let turnout: u128 = vs.iter().map(|v| v.weight).sum();
            let ps = VerdictParams {
                approval_threshold: threshold,
                quorum_weight: turnout + 1,
            };
            prop_assert_eq!(verdict(&vs, &ps).unwrap(), Outcome::Refund);
        }
    }

    #[test]
    fn empty_vote_refunds() {
        assert_eq!(verdict(&[], &majority()).unwrap(), Outcome::Refund);
    }

    #[test]
    fn tie_refunds() {
        let vs = [
            vote(0, Choice::Released, 500_000),
            vote(1, Choice::NotReleased, 500_000),
        ];
        assert_eq!(verdict(&vs, &majority()).unwrap(), Outcome::Refund);
    }

    #[test]
    fn strict_majority_settles_at_quorum() {
        let vs = [
            vote(0, Choice::Released, 500_001),
            vote(1, Choice::NotReleased, 500_000),
        ];
        assert_eq!(verdict(&vs, &majority()).unwrap(), Outcome::Settle);
    }

    #[test]
    fn quorum_counts_both_sides() {
        // 60k + 50k = 110k turnout passes a 100k quorum even though neither
        // side alone reaches it; the split then decides.
        let vs = [
            vote(0, Choice::Released, 60_000),
            vote(1, Choice::NotReleased, 50_000),
        ];
        assert_eq!(verdict(&vs, &majority()).unwrap(), Outcome::Settle);
    }

    #[test]
    fn supermajority_threshold_binds() {
        let ps = VerdictParams {
            approval_threshold: 6_666,
            quorum_weight: 100_000,
        };
        let just_under = [
            vote(0, Choice::Released, 666_600),
            vote(1, Choice::NotReleased, 333_400),
        ];
        assert_eq!(verdict(&just_under, &ps).unwrap(), Outcome::Refund);
        let just_over = [
            vote(0, Choice::Released, 666_700),
            vote(1, Choice::NotReleased, 333_300),
        ];
        assert_eq!(verdict(&just_over, &ps).unwrap(), Outcome::Settle);
    }

    #[test]
    fn overflow_is_an_error() {
        let vs = [
            vote(0, Choice::Released, u128::MAX),
            vote(1, Choice::Released, 1),
        ];
        assert_eq!(verdict(&vs, &majority()), Err(VerdictError::Overflow));
    }
}
