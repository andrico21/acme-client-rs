//! Defaults of the `run` command.

use core::num::NonZeroUsize;

/// Default ACME challenge type (`http-01`) for `run` and `pre-authorize`.
pub(crate) const CHALLENGE_TYPE: &str = "http-01";

/// Default TCP port (`80`) for the standalone HTTP-01 challenge server.
pub(crate) const HTTP_PORT: u16 = 80;

/// Max concurrent DNS propagation checks.
///
/// `NonZeroUsize` because this
/// becomes a `Semaphore` permit count, and zero permits deadlock every
/// propagation task forever — after the TXT records are already published.
/// Built from `MIN` because `unwrap`/`expect` are denied project-wide.
pub(crate) const DNS_PROPAGATION_CONCURRENCY: NonZeroUsize = NonZeroUsize::MIN.saturating_add(4);

/// Default maximum seconds (`300`) to poll an authorization until it is terminal.
pub(crate) const CHALLENGE_TIMEOUT_SECS: u64 = 300;

/// Default filename (`certificate.pem`) for the issued certificate.
pub(crate) const CERT_OUTPUT_FILE: &str = "certificate.pem";

/// Default output path (`private.key`) for the CSR private key.
pub(crate) const KEY_OUTPUT_FILE: &str = "private.key";

/// Default certificate key algorithm (`ec-p384`, ECDSA P-384 with SHA-384).
pub(crate) const CERT_KEY_ALGORITHM: &str = "ec-p384";
