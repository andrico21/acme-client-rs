//! A time limit given by the user, in seconds.

use core::time::Duration;
use std::time::Instant;

/// How long a polling loop may still run.
///
/// Counts elapsed time instead of computing an end point: `Instant` plus a very
/// large `--challenge-timeout` or `--dns-wait` would overflow and panic.
#[derive(Debug, Clone, Copy)]
pub(super) struct Deadline {
    /// When the wait began.
    started: Instant,
    /// The whole time allowed.
    limit: Duration,
}

impl Deadline {
    /// Starts a wait of at most `secs` seconds.
    pub(super) fn after_secs(secs: u64) -> Self {
        Self {
            started: Instant::now(),
            limit: Duration::from_secs(secs),
        }
    }

    /// The time left, or `None` once the limit is reached.
    pub(super) fn remaining(&self) -> Option<Duration> {
        self.limit
            .checked_sub(self.started.elapsed())
            .filter(|left| !left.is_zero())
    }
}

#[cfg(test)]
mod tests {
    #![expect(
        clippy::missing_panics_doc,
        reason = "a test fails by panicking and has no published docs"
    )]
    use super::Deadline;

    #[test]
    fn the_largest_limit_does_not_overflow() {
        assert!(Deadline::after_secs(u64::MAX).remaining().is_some());
    }

    #[test]
    fn a_zero_limit_is_over_at_once() {
        assert_eq!(Deadline::after_secs(0).remaining(), None);
    }
}
