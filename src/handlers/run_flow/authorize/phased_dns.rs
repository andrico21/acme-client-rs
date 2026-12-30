//! Parallel-propagation DNS authorization path.
//!
//! Used when `--dns-hook` is set with `dns-01` or `dns-persist-01`. Provisions
//! all TXT records up front, then waits for propagation concurrently
//! (semaphore-limited), then responds to challenges serially to preserve
//! the ACME nonce chain.

use crate::challenge;
use crate::challenge::dns_persist01;
use crate::challenge::dns01;
use crate::cleanup::CleanupAction;
use crate::defaults::polling;
use crate::handlers::run_flow::deadline::Deadline;
use crate::types::Authorization;
use crate::types::Challenge;
use crate::types::ChallengeToken;
use crate::types::DnsName;
use alloc::sync::Arc;
use anyhow::{Context as _, Result};
use core::time::Duration;
use std::path::Path;
use tokio::sync::Semaphore;
use tokio::task::JoinSet;
use tokio::time::sleep;
use tracing::info;

use crate::client::AcmeClient;
use crate::outln;
use crate::types::{AuthorizationStatus, ChallengeType, Order};

use super::super::super::{
    dns_txt_check, is_challenge_failed, run_dns_hook_cleanup_logged, run_dns_hook_cleanup_silent,
    run_dns_hook_create, run_hook,
};
use super::super::RunContext;
use super::DnsPending;

// NOT cancel-safe: creates DNS records via external hook in Phase 1 and
// signals CAs in Phase 3. Drop mid-pipeline leaves published TXT records
// behind: the registry is drained on SIGINT or the top-level error path, not
// on Drop, and that rollback is best-effort. Caller must run to completion.
// The phase helpers below are immediately awaited in sequence, never spawned
// or raced, so extracting them adds no cancellation point the inline awaits
// did not already have.
pub(super) async fn run_phased_dns(
    ctx: &RunContext<'_>,
    client: &mut AcmeClient,
    order: &Order,
) -> Result<()> {
    let hook = ctx
        .dns_hook
        .context("phased DNS pipeline invoked without --dns-hook (dispatcher bug)")?;

    let mut pending = provision_records(ctx, client, order, hook).await?;
    if pending.is_empty() {
        return Ok(());
    }

    wait_for_propagation(ctx, &mut pending, hook).await?;
    run_hooks_and_respond(ctx, client, &pending).await?;
    poll_authorizations_until_valid(ctx, client, &mut pending, hook).await?;
    cleanup_records(ctx, &mut pending, hook).await;
    Ok(())
}

/// TXT-record material derived from an authorization, owned so the caller can
/// drop its borrow of the authorization before awaiting the create hook.
struct DnsRecordMaterial {
    domain: DnsName,
    challenge_url: url::Url,
    token: Option<ChallengeToken>,
    txt_name: DnsName,
    txt_value: String,
}

// NOT cancel-safe: creates DNS records through an external hook; cancellation
// during hook create or rollback can leave remote TXT records behind.
async fn provision_records(
    ctx: &RunContext<'_>,
    client: &mut AcmeClient,
    order: &Order,
    hook: &Path,
) -> Result<Vec<DnsPending>> {
    let mut pending: Vec<DnsPending> = Vec::new();
    for authz_url in &order.authorizations {
        if let Some(entry) =
            provision_record_for_authz(ctx, client, authz_url, hook, &mut pending).await?
        {
            pending.push(entry);
        }
    }
    Ok(pending)
}

// NOT cancel-safe: may create one DNS record and may run best-effort cleanup
// for previously-created records if hook creation fails.
async fn provision_record_for_authz(
    ctx: &RunContext<'_>,
    client: &mut AcmeClient,
    authz_url: &url::Url,
    hook: &Path,
    pending: &mut [DnsPending],
) -> Result<Option<DnsPending>> {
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
        return Ok(None);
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

    let material = dns_record_material(ctx, client, &authz, ch)?;

    // Run create hook
    info!(
        "Calling DNS hook (create): {} for {}",
        hook.display(),
        material.domain.as_str()
    );
    if let Err(error) = run_dns_hook_create(
        hook,
        &material.domain,
        &material.txt_name,
        &material.txt_value,
        ctx.cli.unsafe_hooks,
    )
    .await
    {
        // Clean up any records we already created
        cleanup_pending_silent(hook, pending, ctx.cli.unsafe_hooks).await;
        return Err(error);
    }
    let cleanup_handle = ctx.cleanup_registry.register(CleanupAction::DnsRecord {
        hook: hook.to_path_buf(),
        domain: material.domain.clone(),
        txt_name: material.txt_name.clone(),
        txt_value: material.txt_value.clone(),
    });

    Ok(Some(DnsPending {
        authz_url: authz_url.clone(),
        domain: material.domain,
        challenge_url: material.challenge_url,
        token: material.token,
        txt_name: material.txt_name,
        txt_value: material.txt_value,
        cleanup_handle: Some(cleanup_handle),
    }))
}

fn dns_record_material(
    ctx: &RunContext<'_>,
    client: &AcmeClient,
    authz: &Authorization,
    ch: &Challenge,
) -> Result<DnsRecordMaterial> {
    let (token, dns_for_pending, txt_name, txt_value) = if ctx.challenge_type
        == ChallengeType::Dns01
    {
        let dns = authz.identifier.as_dns().ok_or_else(|| {
            anyhow::anyhow!(
                "dns-01 challenges are not supported for IP identifiers ({})",
                authz.identifier.value_str()
            )
        })?;
        let proof = ch.token.clone().context("challenge has no token")?;
        let name = dns01::record_name(dns)?;
        let value = dns01::txt_record_value(&proof, client.account_key())?;
        (Some(proof), dns.clone(), name, value)
    } else {
        // dns-persist-01
        let dns = authz.identifier.as_dns().ok_or_else(|| {
            anyhow::anyhow!(
                "dns-persist-01 challenges are not supported for IP identifiers ({})",
                authz.identifier.value_str()
            )
        })?;
        let issuer_names = ch
            .issuer_domain_names
            .as_ref()
            .context("dns-persist-01 challenge has no issuer-domain-names")?;
        if issuer_names.is_empty() || issuer_names.len() > 10 {
            anyhow::bail!("malformed dns-persist-01: issuer-domain-names must have 1-10 entries");
        }
        let primary_issuer = issuer_names
            .first()
            .context("dns-persist-01 issuer-domain-names is empty")?;
        let account_uri = client
            .account_url()
            .context("account URL not known - cannot construct dns-persist-01 record")?
            .to_owned();
        let name = dns_persist01::record_name(dns)?;
        let value = dns_persist01::txt_record_value(
            primary_issuer,
            &account_uri,
            ctx.persist_policy,
            ctx.persist_until,
        )?;
        (None, dns.clone(), name, value)
    };
    Ok(DnsRecordMaterial {
        domain: dns_for_pending,
        challenge_url: ch.url.clone(),
        token,
        txt_name,
        txt_value,
    })
}

// NOT cancel-safe: dropping during best-effort cleanup can leave DNS records
// behind and cleanup handles incomplete.
async fn cleanup_pending_silent(hook: &Path, pending: &mut [DnsPending], unsafe_hooks: bool) {
    for record in pending {
        run_dns_hook_cleanup_silent(
            hook,
            &record.domain,
            &record.txt_name,
            &record.txt_value,
            unsafe_hooks,
        )
        .await;
        if let Some(handle) = record.cleanup_handle.take() {
            handle.complete();
        }
    }
}

// NOT cancel-safe: same contract as `cleanup_pending_silent`, but surfaces
// hook failures to the operator. Used where the run is about to abort for a
// reason the operator needs to see.
async fn cleanup_pending_logged(hook: &Path, pending: &mut [DnsPending], unsafe_hooks: bool) {
    for record in pending {
        run_dns_hook_cleanup_logged(
            hook,
            &record.domain,
            &record.txt_name,
            &record.txt_value,
            unsafe_hooks,
        )
        .await;
        if let Some(handle) = record.cleanup_handle.take() {
            handle.complete();
        }
    }
}

// NOT cancel-safe: cancellation while waiting skips this phase's immediate
// rollback; DNS records remain registered only for best-effort registry cleanup.
async fn wait_for_propagation(
    ctx: &RunContext<'_>,
    pending: &mut [DnsPending],
    hook: &Path,
) -> Result<()> {
    let domain_count = pending.len();
    if let Some(timeout_secs) = ctx.dns_wait {
        if domain_count > 1 {
            info!(
                "Waiting up to {timeout_secs}s for DNS TXT propagation across {domain_count} domains (parallel)..."
            );
        } else {
            info!("Waiting up to {timeout_secs}s for DNS TXT propagation...");
        }

        let semaphore = Arc::new(Semaphore::new(ctx.dns_propagation_concurrency.get()));
        let mut set: JoinSet<Result<(DnsName, bool)>> = JoinSet::new();
        for record in pending.iter() {
            let name = record.txt_name.clone();
            let value = record.txt_value.clone();
            let domain = record.domain.clone();
            let sem = Arc::clone(&semaphore);
            let checker = Arc::clone(ctx.dns_checker().await?);
            drop(set.spawn(async move {
                let _permit = sem
                    .acquire()
                    .await
                    .context("DNS propagation semaphore closed")?;
                let deadline = Deadline::after_secs(timeout_secs);
                while deadline.remaining().is_some() {
                    // Transient resolver errors (NXDOMAIN, SERVFAIL, timeout)
                    // are treated as "not yet propagated" so the deadline path
                    // runs and the cleanup hook fires. Bailing here would skip
                    // cleanup and leak the TXT record (TC-40b/d regression).
                    if matches!(dns_txt_check(&checker, &name, &value).await, Ok(true)) {
                        return Ok((domain, true));
                    }
                    sleep(polling::DNS_PROPAGATION_POLL).await;
                }
                Ok((domain, false))
            }));
        }

        let mut failed: Vec<DnsName> = Vec::new();
        while let Some(result) = set.join_next().await {
            let (domain, found) = result.context("DNS propagation task panicked")??;
            if found {
                info!("DNS TXT record found for {domain}");
            } else {
                failed.push(domain);
            }
        }

        if !failed.is_empty() {
            cleanup_pending_logged(hook, pending, ctx.cli.unsafe_hooks).await;
            anyhow::bail!(
                "DNS TXT records not found within {timeout_secs}s for: {}",
                failed
                    .iter()
                    .map(DnsName::as_str)
                    .collect::<Vec<_>>()
                    .join(", ")
            );
        }
    }
    Ok(())
}

// NOT cancel-safe: runs user hooks and signals ACME challenges; cancellation
// can leave CA validation in progress and DNS records pending cleanup.
async fn run_hooks_and_respond(
    ctx: &RunContext<'_>,
    client: &mut AcmeClient,
    pending: &[DnsPending],
) -> Result<()> {
    for record in pending {
        if let Some(script) = ctx.on_challenge_ready {
            if ctx.challenge_type == ChallengeType::Dns01 {
                let token = record
                    .token
                    .as_ref()
                    .context("dns-01 DnsPending must carry a token")?;
                let key_auth = challenge::key_authorization(token, client.account_key())?;
                run_hook(
                    script,
                    &[
                        ("ACME_DOMAIN", record.domain.as_str()),
                        ("ACME_CHALLENGE_TYPE", ctx.challenge_type.as_str()),
                        ("ACME_TOKEN", token.as_str()),
                        ("ACME_KEY_AUTH", &key_auth),
                        ("ACME_TXT_NAME", record.txt_name.as_str()),
                        ("ACME_TXT_VALUE", &record.txt_value),
                    ],
                    ctx.cli.unsafe_hooks,
                )
                .await?;
            } else {
                run_hook(
                    script,
                    &[
                        ("ACME_DOMAIN", record.domain.as_str()),
                        ("ACME_CHALLENGE_TYPE", ctx.challenge_type.as_str()),
                        ("ACME_TXT_NAME", record.txt_name.as_str()),
                        ("ACME_TXT_VALUE", &record.txt_value),
                    ],
                    ctx.cli.unsafe_hooks,
                )
                .await?;
            }
        }
        drop(client.respond_to_challenge(&record.challenge_url).await?);
        if !ctx.json && !ctx.silent {
            outln!("  Challenge response sent for {}", record.domain);
        }
    }
    Ok(())
}

// NOT cancel-safe: owns the failure-cleanup decision for the whole pending
// set. Cancellation here skips the rollback of every published TXT record;
// only the SIGINT registry remains.
async fn poll_authorizations_until_valid(
    ctx: &RunContext<'_>,
    client: &mut AcmeClient,
    pending: &mut [DnsPending],
    hook: &Path,
) -> Result<()> {
    for idx in 0..pending.len() {
        // The immutable borrow is confined to this block so it ends before the
        // rollback below takes `&mut pending` — no per-iteration clone needed.
        let outcome = {
            let Some(record) = pending.get(idx) else {
                continue;
            };
            poll_one_authorization_until_valid(ctx, client, &record.authz_url, &record.domain).await
        };
        if let Err(error) = outcome {
            cleanup_pending_silent(hook, pending, ctx.cli.unsafe_hooks).await;
            return Err(error);
        }
    }
    Ok(())
}

// cancel-safe: pure polling of one authorization. Every failure path is a
// plain `bail!` with no external side effect; rollback of published TXT
// records is owned by the caller, which holds the whole pending set.
async fn poll_one_authorization_until_valid(
    ctx: &RunContext<'_>,
    client: &mut AcmeClient,
    authz_url: &url::Url,
    domain: &DnsName,
) -> Result<()> {
    let deadline = Deadline::after_secs(ctx.challenge_timeout);
    let mut retry_after: Option<Duration> = None;
    loop {
        let Some(remaining) = deadline.remaining() else {
            anyhow::bail!(
                "authorization for {domain} did not complete within {}s",
                ctx.challenge_timeout
            );
        };
        sleep(super::super::next_poll_delay(retry_after, remaining)).await;
        let (authz, next_retry_after) =
            client.get_authorization_with_retry_after(authz_url).await?;
        retry_after = next_retry_after;
        if !ctx.json && !ctx.silent {
            outln!("  Authorization status for {}: {}", domain, authz.status);
        }

        if let Some(ch) = authz
            .challenges
            .iter()
            .find(|offered| offered.challenge_type == ctx.challenge_type)
        {
            if is_challenge_failed(ch) {
                let detail = ch
                    .error
                    .as_ref()
                    .map_or_default(|error| format!(": {error}"));
                anyhow::bail!("challenge validation failed for {domain}{detail}");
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
                let detail = authz
                    .challenges
                    .iter()
                    .find(|offered| offered.challenge_type == ctx.challenge_type)
                    .and_then(|offered| offered.error.as_ref())
                    .map_or_default(|error| format!(": {error}"));
                anyhow::bail!(
                    "authorization failed for {domain} (status: {}){detail}",
                    authz.status
                );
            }
        }
    }
    Ok(())
}

// NOT cancel-safe: cancellation during cleanup may leave later records
// uncleaned; completed cleanup handles are marked only after each hook returns.
async fn cleanup_records(ctx: &RunContext<'_>, pending: &mut [DnsPending], hook: &Path) {
    for record in pending {
        info!(
            "Calling DNS hook (cleanup): {} for {}",
            hook.display(),
            record.domain
        );
        run_dns_hook_cleanup_logged(
            hook,
            &record.domain,
            &record.txt_name,
            &record.txt_value,
            ctx.cli.unsafe_hooks,
        )
        .await;
        if let Some(handle) = record.cleanup_handle.take() {
            handle.complete();
        }
    }
}
