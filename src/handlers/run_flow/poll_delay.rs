//! How long to sleep between polls.

use core::time::Duration;

use crate::defaults::polling;

/// Sleep length before the next ACME resource re-poll.
///
/// Honors the server's `Retry-After` (RFC 8555 §7.5.1) but bounds it twice:
/// by `ACME_RESOURCE_POLL_MAX`, so a misconfigured or hostile CA cannot stall
/// a renewal job for hours, and by the caller's remaining challenge-timeout
/// budget, so honoring the header can never overshoot `--challenge-timeout`.
/// Unlike order polling there is no outer `timeout` wrapper here to catch an
/// overshoot, which is why the remaining-budget term is load-bearing.
pub(super) fn next_poll_delay(retry_after: Option<Duration>, remaining: Duration) -> Duration {
    retry_after
        .unwrap_or(polling::ACME_RESOURCE_POLL)
        .min(polling::ACME_RESOURCE_POLL_MAX)
        .min(remaining)
}

#[cfg(test)]
mod tests {
    #![expect(
        clippy::missing_panics_doc,
        reason = "a test fails by panicking and has no published docs"
    )]
    use super::next_poll_delay;
    use crate::defaults::polling::{ACME_RESOURCE_POLL, ACME_RESOURCE_POLL_MAX};
    use core::time::Duration;

    #[test]
    fn w2_absent_retry_after_falls_back_to_default_cadence() {
        let remaining = Duration::from_secs(300);
        assert_eq!(next_poll_delay(None, remaining), ACME_RESOURCE_POLL);
    }

    #[test]
    fn w2_server_retry_after_is_honored_when_within_bounds() {
        let remaining = Duration::from_secs(300);
        let got = next_poll_delay(Some(Duration::from_secs(30)), remaining);
        assert_eq!(got, Duration::from_secs(30));
    }

    #[test]
    fn w2_absurd_retry_after_is_capped() {
        let remaining = Duration::from_hours(24);
        let got = next_poll_delay(Some(Duration::from_secs(99_999)), remaining);
        assert_eq!(got, ACME_RESOURCE_POLL_MAX);
    }

    #[test]
    fn w2_sleep_never_overshoots_the_remaining_challenge_timeout() {
        let remaining = Duration::from_secs(7);
        let got = next_poll_delay(Some(Duration::from_secs(30)), remaining);
        assert_eq!(
            got, remaining,
            "honoring Retry-After must not exceed --challenge-timeout"
        );
        assert!(got < ACME_RESOURCE_POLL_MAX);
    }
}
