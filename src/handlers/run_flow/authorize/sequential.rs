//! Sequential authorization path (HTTP-01, TLS-ALPN-01, manual DNS).
//!
//! One identifier at a time: dispatch to a per-challenge-type provisioner,
//! then poll the authorization to a terminal state with appropriate teardown
//! (HTTP server task abort, challenge file removal).

use crate::challenge::http01;
use crate::handlers::run_flow::deadline::Deadline;
use anyhow::{Context as _, Result};
use core::time::Duration;
use tokio::time::sleep;

use crate::client::AcmeClient;
use crate::outln;
use crate::types::{AuthorizationStatus, ChallengeType, Order};

use super::super::super::is_challenge_failed;
use super::super::RunContext;
use super::provisioners::{
    ProvisionResult, provision_dns_persist01, provision_dns01, provision_http01,
    provision_tlsalpn01,
};

// NOT cancel-safe: dispatches to provision_* (each carries side effects:
// HTTP server task, DNS hook, file write) and polls CA. Drop between
// provision and final poll leaves dangling cleanup state.

/// Completes every authorization in `order`, one at a time, skipping those
/// already `valid`.
///
/// # Errors
///
/// Fails if any authorization cannot be fetched, offers no challenge of
/// `ctx.challenge_type` (or the type is unsupported), has no challenge token
/// (except for dns-persist-01), fails provisioning, or does not become valid.
// NOT cancel-safe: delegates to authorize_one per authorization; inherits its
// contract (external provisioning side effects, explicit abort/cleanup).
pub(super) async fn run_sequential(
    ctx: &RunContext<'_>,
    client: &mut AcmeClient,
    order: &Order,
) -> Result<()> {
    for authz_url in &order.authorizations {
        authorize_one(ctx, client, authz_url).await?;
    }
    Ok(())
}

/// Provisions and validates the single authorization at `authz_url`.
///
/// Returns `Ok` without provisioning when the authorization is already
/// `valid`. Dispatches to the provisioner for `ctx.challenge_type`, polls until
/// valid, then cleans up the provisioned resources. On a polling failure, the
/// poll loop performs the cleanup itself.
///
/// # Errors
///
/// Fails if fetching the authorization fails, no challenge of
/// `ctx.challenge_type` is offered (or the type is unsupported), the challenge
/// has no token (except dns-persist-01), the matching provisioner fails, or
/// polling fails.
// NOT cancel-safe: dispatches to per-challenge provisioners with external side
// effects and then authorizes one identifier. Caller must run to completion so
// provisioned HTTP resources are explicitly aborted/cleaned.
async fn authorize_one(
    ctx: &RunContext<'_>,
    client: &mut AcmeClient,
    authz_url: &url::Url,
) -> Result<()> {
    let authz = client.get_authorization(authz_url).await?;
    if !ctx.json && !ctx.silent {
        outln!(
            "Authorization for {} - status: {}",
            authz.identifier.value_str(),
            authz.status
        );
    }

    if authz.status == AuthorizationStatus::Valid {
        if !ctx.json && !ctx.silent {
            outln!("  Already valid, skipping");
        }
        return Ok(());
    }

    let ch = authz
        .challenges
        .iter()
        .find(|offered| offered.challenge_type == ctx.challenge_type)
        .with_context(|| {
            format!(
                "no {} challenge for {}",
                ctx.challenge_type,
                authz.identifier.value_str()
            )
        })?;
    let token = ch.token.as_ref();
    let require_token = || token.context("challenge has no token");

    let mut cleanup = match &ctx.challenge_type {
        ChallengeType::Http01 => {
            provision_http01(ctx, client, &authz, require_token()?, &ch.url).await?
        }
        ChallengeType::Dns01 => {
            provision_dns01(ctx, client, &authz, require_token()?, &ch.url).await?
        }
        ChallengeType::DnsPersist01 => {
            provision_dns_persist01(ctx, client, &authz, ch, &ch.url).await?
        }
        ChallengeType::TlsAlpn01 => {
            provision_tlsalpn01(ctx, client, &authz, require_token()?, &ch.url).await?
        }
        other @ ChallengeType::Unknown(_) => {
            anyhow::bail!("unsupported challenge type: {other}")
        }
    };
    let domain_display = authz.identifier.value_str().into_owned();
    poll_authorization_until_valid(ctx, client, authz_url, &domain_display, &mut cleanup).await?;

    // Clean up after successful validation
    cleanup_provision_result(&mut cleanup);
    Ok(())
}

/// Polls `authz_url` until the authorization is `valid`.
///
/// Sleeps before each request for the server's `Retry-After` (RFC 8555
/// §7.5.1), defaulting to 2 seconds when the header is absent, and caps the
/// delay at 5 minutes and at the remaining `ctx.challenge_timeout` (seconds).
///
/// # Errors
///
/// Fails if an authorization fetch fails, a challenge of `ctx.challenge_type`
/// has status `invalid`, the authorization reaches `invalid`, `deactivated`,
/// `expired`, or `revoked`, or the deadline is reached before a poll. The
/// deadline is checked before each sleep, so the final request can outlast it.
///
/// Cleanup runs before the error is returned for every failure after a
/// successful fetch; a failed fetch returns without cleanup.
// NOT cancel-safe: owns the post-provision polling window. Cancellation before
// this helper returns skips explicit HTTP server abort/file cleanup for the
// in-flight challenge.
async fn poll_authorization_until_valid(
    ctx: &RunContext<'_>,
    client: &mut AcmeClient,
    authz_url: &url::Url,
    domain_display: &str,
    cleanup: &mut ProvisionResult,
) -> Result<()> {
    // Poll authorization until terminal (max ctx.challenge_timeout)
    let deadline = Deadline::after_secs(ctx.challenge_timeout);
    let mut retry_after: Option<Duration> = None;
    loop {
        let Some(remaining) = deadline.remaining() else {
            cleanup_provision_result(cleanup);
            anyhow::bail!(
                "authorization for {domain_display} did not complete within {}s",
                ctx.challenge_timeout
            );
        };
        sleep(super::super::next_poll_delay(retry_after, remaining)).await;
        let (authz, next_retry_after) =
            client.get_authorization_with_retry_after(authz_url).await?;
        retry_after = next_retry_after;
        if !ctx.json && !ctx.silent {
            outln!("  Authorization status: {}", authz.status);
        }

        // Surface challenge-level errors early (only if terminal)
        if let Some(ch) = authz
            .challenges
            .iter()
            .find(|offered| offered.challenge_type == ctx.challenge_type)
        {
            if is_challenge_failed(ch) {
                cleanup_provision_result(cleanup);
                let detail = ch
                    .error
                    .as_ref()
                    .map_or_default(|error| format!(": {error}"));
                anyhow::bail!("challenge validation failed for {domain_display}{detail}");
            }
            if let Some(err) = &ch.error {
                tracing::debug!(
                    "Challenge has error but status is {} (will keep polling): {err}",
                    ch.status
                );
            }
        }

        match authz.status {
            AuthorizationStatus::Valid => break,
            AuthorizationStatus::Pending => {}
            AuthorizationStatus::Invalid
            | AuthorizationStatus::Deactivated
            | AuthorizationStatus::Expired
            | AuthorizationStatus::Revoked => {
                cleanup_provision_result(cleanup);
                let detail = authz
                    .challenges
                    .iter()
                    .find(|offered| offered.challenge_type == ctx.challenge_type)
                    .and_then(|offered| offered.error.as_ref())
                    .map_or_default(|error| format!(": {error}"));
                anyhow::bail!(
                    "authorization failed for {domain_display} (status: {}){detail}",
                    authz.status
                );
            }
        }
    }
    Ok(())
}

/// Abort the standalone HTTP-01 server task and remove any challenge file.
///
/// Takes `&mut` and uses `take()` so the `JoinHandle` is always explicitly
/// aborted: dropping one detaches the task instead of stopping it. The
/// registry handle is completed last, once the resource is actually released.
fn cleanup_provision_result(cleanup: &mut ProvisionResult) {
    if let Some(handle) = cleanup.serve_task.take() {
        handle.abort();
    }
    if let Some(file) = &cleanup.challenge_file {
        http01::cleanup_challenge_file(file);
    }
    if let Some(handle) = cleanup.cleanup_handle.take() {
        handle.complete();
    }
}

#[cfg(test)]
mod tests {
    #![expect(
        clippy::missing_errors_doc,
        clippy::missing_panics_doc,
        clippy::panic_in_result_fn,
        reason = "a test fails by panicking and has no published docs"
    )]

    use super::{ProvisionResult, cleanup_provision_result};
    use crate::cleanup::{CleanupAction, CleanupRegistry};
    use std::fs;

    #[test]
    fn i10_cleanup_provision_result_deregisters_the_http01_action() -> anyhow::Result<()> {
        let tmp = tempfile::tempdir()?;
        let token_file = tmp.path().join("token");
        fs::write(&token_file, "key-authorization")?;

        let registry = CleanupRegistry::new();
        let mut cleanup = ProvisionResult {
            challenge_file: Some(token_file.clone()),
            serve_task: None,
            cleanup_handle: Some(
                registry.register(CleanupAction::HttpChallengeFile(token_file.clone())),
            ),
        };

        cleanup_provision_result(&mut cleanup);
        assert!(
            !token_file.exists(),
            "happy path must remove the token file"
        );

        // A later SIGINT must not re-fire an action for a resource already
        // released: re-create the file and prove the drain leaves it alone.
        fs::write(&token_file, "unrelated")?;
        registry.run_all_sync(false);
        assert!(
            token_file.exists(),
            "completed action must be de-registered, but the drain removed the file"
        );
        Ok(())
    }
}
