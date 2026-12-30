//! Internal polling intervals.

use core::time::Duration;

/// Sleep between ACME resource re-polls (challenge / authorization / order
/// status).
///
/// RFC 8555 §7.5.1 recommends honoring server `Retry-After`; we
/// fall back to this when the header is absent. Kept short because Pebble
/// + Let's Encrypt typically transition within a few seconds.
pub(crate) const ACME_RESOURCE_POLL: Duration = Duration::from_secs(2);

/// Upper bound applied to server-provided `Retry-After` values. Prevents a
/// misconfigured CA (or a malicious header) from stalling a renewal job
/// for hours; legitimate CAs send seconds to low minutes.
pub(crate) const ACME_RESOURCE_POLL_MAX: Duration = Duration::from_mins(5);

/// Sleep between DNS TXT propagation re-checks during `--dns-wait`.
///
/// Longer
/// than the ACME poll because authoritative-NS query is heavier and TTL
/// floors on real DNS providers are typically 30-60s — polling faster than
/// 5s would just waste resolver round-trips without finding the record
/// sooner.
pub(crate) const DNS_PROPAGATION_POLL: Duration = Duration::from_secs(5);

/// Upper bound on order-finalization polling.
///
/// RFC 8555 §7.4 does not set
/// one, but a wedged order should not hang the client forever — Let's
/// Encrypt and Pebble both transition within seconds; 10 minutes is a
/// generous ceiling that surfaces stuck orders as a clean timeout error.
pub(crate) const ORDER_POLL_TIMEOUT: Duration = Duration::from_mins(10);
