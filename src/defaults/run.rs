//! Defaults of the `run` command.

use core::num::NonZeroUsize;

pub(crate) const CHALLENGE_TYPE: &str = "http-01";

pub(crate) const HTTP_PORT: u16 = 80;

/// Max concurrent DNS propagation checks.
///
/// `NonZeroUsize` because this
/// becomes a `Semaphore` permit count, and zero permits deadlock every
/// propagation task forever — after the TXT records are already published.
/// Built from `MIN` because `unwrap`/`expect` are denied project-wide.
pub(crate) const DNS_PROPAGATION_CONCURRENCY: NonZeroUsize = NonZeroUsize::MIN.saturating_add(4);

pub(crate) const CHALLENGE_TIMEOUT_SECS: u64 = 300;

pub(crate) const CERT_OUTPUT_FILE: &str = "certificate.pem";

pub(crate) const KEY_OUTPUT_FILE: &str = "private.key";

pub(crate) const CERT_KEY_ALGORITHM: &str = "ec-p384";
