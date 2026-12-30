//! Per-challenge-type provisioners for the sequential authorization path.
//!
//! Each `provision_*` fn handles the "set up + signal ready + respond" steps
//! for one challenge type. The shared poll loop in `sequential.rs` then waits
//! for the authorization to reach a terminal state.
//!
//! HTTP-01 is the only provisioner that produces teardown state (a challenge
//! file path and/or a background server task). All provisioners return
//! `ProvisionResult` for uniformity.

use crate::challenge;
use crate::challenge::dns_persist01;
use crate::challenge::dns01;
use crate::challenge::http01;
use crate::challenge::tlsalpn01;
use crate::cleanup::CleanupAction;
use crate::cleanup::CleanupHandle;
use crate::defaults::polling;
use crate::handlers::run_flow::deadline::Deadline;
use crate::types::Challenge;
use crate::types::DnsName;
use anyhow::{Context as _, Result};
use std::path::PathBuf;
use tokio::task;
use tokio::task::JoinHandle;
use tokio::time::sleep;
use tracing::info;

use crate::client::AcmeClient;
use crate::outln;
use crate::types::{Authorization, ChallengeToken};

use super::super::super::{run_hook, wait_for_enter};
use super::super::RunContext;

/// Teardown state produced by a provisioner.
///
/// Only HTTP-01 standalone mode populates `serve_task`; only HTTP-01 file mode
/// populates `challenge_file`. Other provisioners return `Default::default()`.
/// `cleanup_handle` de-registers the SIGINT fallback once teardown has run, so
/// a later Ctrl-C does not re-fire an action for a resource already released.
#[derive(Default)]
pub(super) struct ProvisionResult {
    /// Token file written in `--challenge-dir` mode; `None` for standalone and
    /// non-HTTP-01 provisioners.
    pub challenge_file: Option<PathBuf>,
    /// Background HTTP-01 server task from standalone mode; `None` otherwise.
    pub serve_task: Option<JoinHandle<Result<(), anyhow::Error>>>,
    /// Handle that de-registers the registered SIGINT cleanup action; the
    /// caller calls `complete()` after teardown, once the resource is released.
    /// `None` when no cleanup action was registered.
    pub cleanup_handle: Option<CleanupHandle>,
}

/// Prepares HTTP-01 validation and asks the ACME server to check it.
///
/// File mode (`ctx.challenge_dir` set) writes the token file and returns its
/// path; standalone mode binds `ctx.http_port` on `0.0.0.0` and returns the
/// server task.
///
/// # Errors
///
/// Fails if the account key thumbprint or challenge file write fails, the
/// standalone listener cannot bind (`AddrInUse`, privileged-port permission,
/// or another bind error), or `respond_to_challenge` fails (transport,
/// non-success status, or invalid JSON). An error carried by the challenge
/// response is only warned about.
// NOT cancel-safe: spawns HTTP-01 server task, writes challenge file, and
// signals CA via respond_to_challenge. Drop mid-flow leaves a registered
// JoinHandle/file in CleanupRegistry, which is drained only on SIGINT or the
// top-level error path — not on Drop — and the CA may already be polling.
// Caller (sequential.rs) must run to completion.
// HTTP-01 file cleanup is registered before the file is written, so a
// cancellation in that window cannot leak a token file.
pub(super) async fn provision_http01(
    ctx: &RunContext<'_>,
    client: &mut AcmeClient,
    authz: &Authorization,
    token: &ChallengeToken,
    challenge_url: &url::Url,
) -> Result<ProvisionResult> {
    let mut result = ProvisionResult::default();

    let validation_url = format!(
        "http://{}/.well-known/acme-challenge/{token}",
        authz.identifier.value_str()
    );
    info!("ACME server will validate via: {validation_url}");

    if let Some(dir) = ctx.challenge_dir {
        // File mode: write token file for an existing web server.
        // Cleanup is registered BEFORE the write so a cancellation between
        // the two cannot leak the token file; `cleanup_challenge_file`
        // tolerates a path that does not exist yet.
        let auth = http01::response_body(token, client.account_key())?;
        let file = http01::challenge_file_path(dir, token);
        result.cleanup_handle = Some(
            ctx.cleanup_registry
                .register(CleanupAction::HttpChallengeFile(file.clone())),
        );
        let write_path = file.clone();
        task::spawn_blocking(move || http01::write_challenge_file_blocking(&write_path, &auth))
            .await??;
        if !ctx.json && !ctx.silent {
            outln!("  Challenge file written to {}", file.display());
        }
        result.challenge_file = Some(file);
    } else {
        // Standalone mode: bind a TCP server
        if ctx.http_port != 80 {
            tracing::warn!(
                "HTTP-01 validation (RFC 8555 \u{a7}8.3) always targets port 80.\n  \
                 Your server is listening on port {}.\n  \
                 Ensure traffic to port 80 is forwarded to port {}, \
                 or use --challenge-dir with an existing web server.",
                ctx.http_port,
                ctx.http_port
            );
        }
        let auth = http01::response_body(token, client.account_key())?;
        let path = http01::challenge_path(token);

        let listener = http01::bind_or_suggest(ctx.http_port).await?;
        info!("HTTP-01 server listening on 0.0.0.0:{}", ctx.http_port);

        let task = tokio::spawn(http01::run_accept_loop(listener, auth, path));
        result.cleanup_handle = Some(
            ctx.cleanup_registry
                .register(CleanupAction::ServerTask(task.abort_handle())),
        );
        result.serve_task = Some(task);
    }

    // Yield briefly so the HTTP-01 server task is ready
    // before telling the CA to validate.
    task::yield_now().await;

    let ch_resp = client.respond_to_challenge(challenge_url).await?;
    if let Some(err) = &ch_resp.error {
        // Some CAs (e.g. step-ca) validate synchronously during the
        // challenge POST and may return an error on a still-pending
        // challenge. Per RFC 8555 §7.5.1 this is just a failed
        // attempt — the authorization may still succeed on retry.
        // Log a warning and let the polling loop handle it.
        tracing::warn!("HTTP-01 challenge returned error (will keep polling): {err}");
    }
    if !ctx.json && !ctx.silent {
        outln!("  Challenge response sent - waiting for validation...");
    }

    Ok(result)
}

/// Prints manual DNS-01 instructions unless `ctx.silent`, waits for the TXT
/// record, runs the optional `on_challenge_ready` hook, and asks the ACME
/// server to validate.
///
/// Waits by polling `dns_txt_check` when `ctx.dns_wait` is `Some` (seconds),
/// otherwise for Enter unless `ctx.silent`; `ctx.dns_hook` must be `None`
/// (debug-asserted).
///
/// # Errors
///
/// Fails if the identifier is an IP address, the TXT record name or value
/// cannot be built, printing instructions fails, DNS propagation times out or
/// a lookup fails, Enter cannot be read because stdout is closed, the account
/// key thumbprint or `on_challenge_ready` hook fails, or `respond_to_challenge`
/// fails.
// NOT cancel-safe: may invoke external DNS create hook (remote side effect)
// and signal CA. Drop between hook success and respond_to_challenge leaves
// the TXT record published with no cleanup. Caller must run to completion.
pub(super) async fn provision_dns01(
    ctx: &RunContext<'_>,
    client: &mut AcmeClient,
    authz: &Authorization,
    token: &ChallengeToken,
    challenge_url: &url::Url,
) -> Result<ProvisionResult> {
    let dns = authz.identifier.as_dns().ok_or_else(|| {
        anyhow::anyhow!(
            "dns-01 challenges are not supported for IP identifiers ({})",
            authz.identifier.value_str()
        )
    })?;
    let txt_name = dns01::record_name(dns)?;
    let txt_value = dns01::txt_record_value(token, client.account_key())?;

    // Dispatcher invariant (see `authorize::authorize`): the sequential path is
    // chosen for DNS challenges only when no --dns-hook is set; the hooked case
    // goes to phased_dns. Asserted so a dispatcher change surfaces here.
    debug_assert!(
        ctx.dns_hook.is_none(),
        "sequential dns-01 path reached with --dns-hook set"
    );
    if !ctx.silent {
        dns01::print_instructions(dns, token, client.account_key())?;
    }

    if let Some(timeout_secs) = ctx.dns_wait {
        wait_for_dns_propagation(ctx, &txt_name, &txt_value, timeout_secs).await?;
    } else if !ctx.silent {
        // Interactive: wait for Enter
        outln!("Press Enter once the record has propagated...");
        wait_for_enter().await?;
    } else {
        // Silent mode: nobody is there to press Enter.
    }

    if let Some(script) = ctx.on_challenge_ready {
        let key_auth = challenge::key_authorization(token, client.account_key())?;
        run_hook(
            script,
            &[
                ("ACME_DOMAIN", dns.as_str()),
                ("ACME_CHALLENGE_TYPE", ctx.challenge_type.as_str()),
                ("ACME_TOKEN", token.as_str()),
                ("ACME_KEY_AUTH", &key_auth),
                ("ACME_TXT_NAME", txt_name.as_str()),
                ("ACME_TXT_VALUE", &txt_value),
            ],
            ctx.cli.unsafe_hooks,
        )
        .await?;
    }

    drop(client.respond_to_challenge(challenge_url).await?);
    Ok(ProvisionResult::default())
}

/// Validates the CA's issuer names, builds the persistent dns-persist-01 TXT
/// record, prints instructions unless `ctx.silent`, and waits for propagation.
///
/// Runs the optional `on_challenge_ready` hook, then asks the ACME server to
/// validate. `ctx.persist_until` is a Unix timestamp included in the record
/// when set; `ctx.persist_policy` is an optional `policy` parameter value
/// included when set. Waits like `provision_dns01`.
///
/// # Errors
///
/// Fails if the identifier is an IP address, `issuer_domain_names` is missing,
/// empty, or has more than 10 entries, the account URL is unknown, the record
/// name or value fails validation, printing instructions fails, propagation
/// times out or a DNS lookup fails, Enter cannot be read because stdout is
/// closed, the hook fails, or `respond_to_challenge` fails.
// NOT cancel-safe: identical contract to provision_dns01 — external DNS
// hook + CA signal. dns-persist-01 record is intentionally long-lived.
pub(super) async fn provision_dns_persist01(
    ctx: &RunContext<'_>,
    client: &mut AcmeClient,
    authz: &Authorization,
    ch: &Challenge,
    challenge_url: &url::Url,
) -> Result<ProvisionResult> {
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
    let txt_name = dns_persist01::record_name(dns)?;
    let txt_value = dns_persist01::txt_record_value(
        primary_issuer,
        &account_uri,
        ctx.persist_policy,
        ctx.persist_until,
    )?;

    // Same dispatcher invariant as `provision_dns01`.
    debug_assert!(
        ctx.dns_hook.is_none(),
        "sequential dns-persist-01 path reached with --dns-hook set"
    );
    if !ctx.silent {
        dns_persist01::print_instructions(
            dns,
            issuer_names,
            &account_uri,
            ctx.persist_policy,
            ctx.persist_until,
        )?;
    }

    if let Some(timeout_secs) = ctx.dns_wait {
        wait_for_dns_propagation(ctx, &txt_name, &txt_value, timeout_secs).await?;
    } else if !ctx.silent {
        outln!("Press Enter once the record has propagated...");
        wait_for_enter().await?;
    } else {
        // Silent mode: nobody is there to press Enter.
    }

    if let Some(script) = ctx.on_challenge_ready {
        run_hook(
            script,
            &[
                ("ACME_DOMAIN", dns.as_str()),
                ("ACME_CHALLENGE_TYPE", ctx.challenge_type.as_str()),
                ("ACME_TXT_NAME", txt_name.as_str()),
                ("ACME_TXT_VALUE", &txt_value),
            ],
            ctx.cli.unsafe_hooks,
        )
        .await?;
    }

    drop(client.respond_to_challenge(challenge_url).await?);
    Ok(ProvisionResult::default())
}

/// Prints manual TLS-ALPN-01 instructions, waits for Enter unless `ctx.silent`,
/// runs the optional `on_challenge_ready` hook, and asks the ACME server to
/// validate; the TLS server must be provided externally.
///
/// # Errors
///
/// Fails if printing instructions fails, Enter cannot be read because stdout
/// is closed, the account key thumbprint or `on_challenge_ready` hook fails,
/// or `respond_to_challenge` fails.
// NOT cancel-safe: invokes on_challenge_ready hook (remote side effect)
// then signals CA. User must keep TLS-ALPN server alive externally.
pub(super) async fn provision_tlsalpn01(
    ctx: &RunContext<'_>,
    client: &mut AcmeClient,
    authz: &Authorization,
    token: &ChallengeToken,
    challenge_url: &url::Url,
) -> Result<ProvisionResult> {
    if !ctx.silent {
        tlsalpn01::print_instructions(&authz.identifier.value_str(), token, client.account_key())?;
        outln!("Press Enter once the TLS server is configured...");
        wait_for_enter().await?;
    }

    if let Some(script) = ctx.on_challenge_ready {
        let key_auth = challenge::key_authorization(token, client.account_key())?;
        run_hook(
            script,
            &[
                ("ACME_DOMAIN", &authz.identifier.value_str()),
                ("ACME_CHALLENGE_TYPE", ctx.challenge_type.as_str()),
                ("ACME_TOKEN", token.as_str()),
                ("ACME_KEY_AUTH", &key_auth),
            ],
            ctx.cli.unsafe_hooks,
        )
        .await?;
    }

    drop(client.respond_to_challenge(challenge_url).await?);
    Ok(ProvisionResult::default())
}

/// Polls the DNS TXT record for `txt_name` every 5 seconds until its value
/// matches `txt_value` byte for byte or `timeout_secs` elapses.
///
/// `timeout_secs` is in seconds; 0 fails without polling. A failed check
/// sleeps a full 5-second interval, so the timeout can be overshot by up to 5
/// seconds.
///
/// # Errors
///
/// Fails if the DNS checker cannot be initialized, a TXT lookup fails, or the
/// record is not found with the expected value before the timeout.
// cancel-safe: pure DNS polling loop with sleep; no external mutation.
// Dropping aborts the wait with no side effects.
async fn wait_for_dns_propagation(
    ctx: &RunContext<'_>,
    txt_name: &DnsName,
    txt_value: &str,
    timeout_secs: u64,
) -> Result<()> {
    info!("Waiting up to {timeout_secs}s for DNS TXT propagation...");
    let deadline = Deadline::after_secs(timeout_secs);
    while deadline.remaining().is_some() {
        if super::super::super::dns_txt_check(ctx.dns_checker().await?, txt_name, txt_value).await?
        {
            info!("DNS TXT record found");
            return Ok(());
        }
        tracing::debug!("DNS TXT not yet visible, retrying in 5s...");
        sleep(polling::DNS_PROPAGATION_POLL).await;
    }
    anyhow::bail!("DNS TXT record for {txt_name} not found within {timeout_secs}s")
}
