//! Chooses how the challenges are answered.

use crate::cleanup::CleanupHandle;
use crate::client::AcmeClient;
use crate::types::{ChallengeToken, ChallengeType, DnsName, Order};
use anyhow::Result;
use tracing::info;

use super::super::RunContext;
use super::{phased_dns, sequential};

/// Per-domain state carried through the phased-DNS pipeline.
///
/// Lifted out of the original `authorize` fn body so it is reachable from the
/// `phased_dns` submodule. Each instance represents one TXT record that has
/// been created (via the DNS hook) and is awaiting propagation + validation.
pub(super) struct DnsPending {
    /// URL of the authorization this record belongs to; polled for validation.
    pub authz_url: url::Url,
    /// Identifier being validated; used as `ACME_DOMAIN` and in messages.
    pub domain: DnsName,
    /// URL of the challenge to respond to.
    pub challenge_url: url::Url,
    /// dns-01 challenge token; `None` for dns-persist-01.
    pub token: Option<ChallengeToken>,
    /// TXT record name to publish (`_acme-challenge.` or `_validation-persist.`
    /// plus the base domain, with any `*.` wildcard prefix stripped and no
    /// trailing dot).
    pub txt_name: DnsName,
    /// TXT record value to publish: base64url SHA-256 of the key authorization
    /// for dns-01, or the RFC 8659 issue-value string for dns-persist-01.
    pub txt_value: String,
    /// Handle that de-registers the cleanup action after the cleanup hook has
    /// been run; `None` once cleanup has been attempted.
    pub cleanup_handle: Option<CleanupHandle>,
}

/// Authorizes every authorization in `order`, skipping already-`valid` ones,
/// using parallel DNS propagation when a DNS hook is configured for dns-01 or
/// dns-persist-01, and the sequential path otherwise.
///
/// # Errors
///
/// Fails if an authorization fetch fails, the configured challenge type is not
/// offered or is unsupported, provisioning fails (missing token, IP identifier,
/// malformed dns-persist-01 issuer list or unknown account URL, record
/// name/value validation, account key thumbprint or key authorization, create
/// hook, HTTP server bind or challenge file write), DNS propagation cannot be
/// checked or times out (`--dns-wait` expiry, resolver initialization failure,
/// lookup failure, propagation task panic), printing instructions or waiting
/// for Enter fails, the ready hook fails or times out, a challenge response
/// cannot be sent, or polling fails (authorization fetch error, challenge
/// `invalid`, authorization `invalid`/`deactivated`/`expired`/`revoked`, or
/// `--challenge-timeout` expiry).
// NOT cancel-safe: thin dispatcher to run_phased_dns / run_sequential.
// Inherits NOT-cancel-safe contract from both pipelines.
pub(crate) async fn authorize(
    ctx: &RunContext<'_>,
    client: &mut AcmeClient,
    order: &Order,
) -> Result<()> {
    info!(
        "Step {}: Completing authorizations",
        if ctx.pre_authorize { 4_i32 } else { 3_i32 }
    );

    // DNS challenges with a hook benefit from parallel propagation waiting:
    // all TXT records are created first, then all propagation checks run
    // concurrently, then challenges are responded to serially (nonce chain).
    let use_parallel_dns = ctx.dns_hook.is_some()
        && (ctx.challenge_type == ChallengeType::Dns01
            || ctx.challenge_type == ChallengeType::DnsPersist01);

    if use_parallel_dns {
        phased_dns::run_phased_dns(ctx, client, order).await
    } else {
        sequential::run_sequential(ctx, client, order).await
    }
}
