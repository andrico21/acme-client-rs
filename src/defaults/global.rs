//! Defaults of the global options.

/// Local Pebble dev server. Production users override.
pub(crate) const DIRECTORY_URL: &str = "https://localhost:14000/dir";

/// Default path of the ACME account key (PKCS#8 PEM), resolved relative to the working directory.
pub(crate) const ACCOUNT_KEY_FILE: &str = "account.key";

/// TCP + TLS handshake. Whole-request timeout is fixed at 120s elsewhere.
pub(crate) const CONNECT_TIMEOUT_SECS: u64 = 15;
