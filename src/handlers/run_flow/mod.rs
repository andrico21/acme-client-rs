//! Full end-to-end issuance/renewal flow (the 'run' subcommand).
//!
//! This is the largest handler — it orchestrates account lookup, ARI-driven
//! renewal decisions, order placement, challenge fulfillment (HTTP-01,
//! DNS-01, DNS-PERSIST-01, TLS-ALPN-01), CSR generation, finalization,
//! and post-issuance hook invocation.
//!
//! `cmd_run` is a thin dispatcher: preflight → context build → renewal
//! check → account → optional preauth → order → authorize → finalize.
//! Each phase lives in a sibling module and borrows the shared `RunContext`.

use crate::cleanup::CleanupRegistry;
use crate::defaults::polling;
use crate::dns_check::Dnssec;
use crate::fs_secure;
use alloc::sync::Arc;
use core::num::NonZeroUsize;
use core::time::Duration;
use std::path::Path;
mod account_step;
mod authorize;
mod deadline;
mod finalize;
#[cfg(test)]
mod flow_tests;
mod order_step;
mod preauth;
mod preflight;
mod renewal;

use anyhow::{Context as _, Result};

use crate::cli::{CertKeyAlgorithm, Cli, OutputFormat, RunArgs};
use crate::client::AcmeClient;
use crate::dns_check::DnsChecker;
use crate::types::{ChallengeType, Identifier};
use tokio::sync::OnceCell;

use super::check_wildcard_compatible;

/// Shared state for every phase of the run subcommand.
///
/// Built once in `cmd_run` from CLI args and normalized inputs; each phase
/// module borrows it mutably. Mutable fields (`ari_cert_id`, `early_client`)
/// are set by the renewal phase and consumed by later phases.
#[expect(
    clippy::struct_excessive_bools,
    reason = "each bool is one command-line switch"
)]
pub(super) struct RunContext<'ctx> {
    pub cli: &'ctx Cli,
    pub challenge_type: ChallengeType,
    pub http_port: u16,
    pub challenge_dir: Option<&'ctx Path>,
    pub dns_hook: Option<&'ctx Path>,
    pub dns_wait: Option<u64>,
    pub dns_propagation_concurrency: NonZeroUsize,
    pub challenge_timeout: u64,
    pub cert_output: &'ctx Path,
    pub key_output: &'ctx Path,
    pub reuse_key: Option<&'ctx Path>,
    pub days: Option<u32>,
    pub key_password: Option<secrecy::SecretString>,
    pub key_password_file: Option<&'ctx Path>,
    pub on_challenge_ready: Option<&'ctx Path>,
    pub on_cert_issued: Option<&'ctx Path>,
    pub eab_kid: Option<&'ctx str>,
    pub eab_hmac_key: Option<secrecy::SecretString>,
    pub pre_authorize: bool,
    pub ari: bool,
    pub reissue_on_mismatch: bool,
    pub print_cert: bool,
    pub persist_policy: Option<&'ctx str>,
    pub persist_until: Option<u64>,
    pub cert_key_alg: CertKeyAlgorithm,
    pub profile: Option<&'ctx str>,
    pub force: bool,
    /// `cert_output` existed when the run started, so this run replaces that
    /// certificate and may overwrite its key. Set in `cmd_run`.
    pub replacing_existing: bool,
    pub contact: Option<&'ctx str>,
    pub cleanup_registry: &'ctx CleanupRegistry,

    pub domains: Vec<String>,
    pub dns_checker_cell: OnceCell<Arc<DnsChecker>>,
    pub json: bool,
    pub silent: bool,

    pub ari_cert_id: Option<String>,
    pub early_client: Option<AcmeClient>,
}

impl<'ctx> RunContext<'ctx> {
    /// Build the shared run-flow context from CLI inputs.
    ///
    /// Sync (no I/O). The DNS resolver is constructed lazily on first
    /// propagation check via [`Self::dns_checker`], so HTTP-01-only runs
    /// never pay the resolver-construction cost. The caller must have
    /// already parsed `challenge_type` and run preflight validation /
    /// auto-generate-key side effects.
    pub(super) fn build(
        cli: &'ctx Cli,
        args: &'ctx RunArgs,
        challenge_type: ChallengeType,
        cleanup_registry: &'ctx CleanupRegistry,
    ) -> Result<Self> {
        let domains: Vec<String> = args
            .domains
            .iter()
            .map(|d| Identifier::from_str_auto(d).map(|id| id.value_str().into_owned()))
            .collect::<Result<Vec<_>>>()?;

        let json = cli.output_format == OutputFormat::Json;
        let silent = cli.silent;

        Ok(RunContext {
            cli,
            challenge_type,
            http_port: args.http_port,
            challenge_dir: args.challenge_dir.as_deref(),
            dns_hook: args.dns_hook.as_deref(),
            dns_wait: args.dns_wait,
            dns_propagation_concurrency: args.dns_propagation_concurrency,
            challenge_timeout: args.challenge_timeout,
            cert_output: &args.cert_output,
            key_output: &args.key_output,
            reuse_key: args.reuse_key.as_deref(),
            days: args.days,
            key_password: args.key_password.clone(),
            key_password_file: args.key_password_file.as_deref(),
            on_challenge_ready: args.on_challenge_ready.as_deref(),
            on_cert_issued: args.on_cert_issued.as_deref(),
            eab_kid: args.eab_kid.as_deref(),
            eab_hmac_key: args.eab_hmac_key.clone(),
            pre_authorize: args.pre_authorize,
            ari: args.ari,
            reissue_on_mismatch: args.reissue_on_mismatch,
            print_cert: args.print_cert,
            persist_policy: args.persist_policy.as_deref(),
            persist_until: args.persist_until,
            cert_key_alg: args.cert_key_algorithm,
            profile: args.profile.as_deref(),
            force: args.force,
            replacing_existing: false,
            contact: args.contact.as_deref(),
            cleanup_registry,
            domains,
            dns_checker_cell: OnceCell::new(),
            json,
            silent,
            ari_cert_id: None,
            early_client: None,
        })
    }

    /// Lazily construct (or return the cached) DNS resolver used by dns-01
    /// and dns-persist-01 propagation checks. HTTP-01-only runs never call
    /// this and therefore never pay the resolver-construction cost — and,
    /// more importantly, never fail at startup over a misconfigured
    /// `resolv.conf` they would not have read.
    // cancel-safe: init closure is synchronous resolver construction (no I/O
    // awaits); once initialized, returns the cached Arc immediately.
    pub(super) async fn dns_checker(&self) -> Result<&Arc<DnsChecker>> {
        self.dns_checker_cell
            .get_or_try_init(async || {
                Ok(Arc::new(
                    DnsChecker::new(
                        self.cli.dns_check_mode,
                        if self.cli.dns_check_dnssec {
                            Dnssec::On
                        } else {
                            Dnssec::Off
                        },
                    )
                    .context("failed to initialize DNS resolver for dns-01 propagation checks")?,
                ))
            })
            .await
    }
}

/// Sleep length before the next ACME resource re-poll.
///
/// Honors the server's `Retry-After` (RFC 8555 §7.5.1) but bounds it twice:
/// by `ACME_RESOURCE_POLL_MAX`, so a misconfigured or hostile CA cannot stall
/// a renewal job for hours, and by the caller's remaining challenge-timeout
/// budget, so honoring the header can never overshoot `--challenge-timeout`.
/// Unlike order polling there is no outer `timeout` wrapper here to catch an
/// overshoot, which is why the remaining-budget term is load-bearing.
fn next_poll_delay(retry_after: Option<Duration>, remaining: Duration) -> Duration {
    retry_after
        .unwrap_or(polling::ACME_RESOURCE_POLL)
        .min(polling::ACME_RESOURCE_POLL_MAX)
        .min(remaining)
}

// ── Full automated flow ─────────────────────────────────────────────────────

// NOT cancel-safe: top-level end-to-end flow. Inherits NOT-cancel-safe
// contract from authorize, finalize, and hook calls. Rollback of challenge
// files, DNS records and the server task runs on the explicit error branches,
// on SIGINT via the cleanup registry, and on the top-level error path in
// `main`; there is no `Drop` impl. An issued certificate (if finalize
// completed) is still lost.
pub(crate) async fn cmd_run(
    cli: &Cli,
    args: &RunArgs,
    cleanup_registry: &CleanupRegistry,
) -> Result<()> {
    let challenge_type = ChallengeType::parse_strict(&args.challenge_type)?;
    // Wildcard / challenge-type compatibility runs BEFORE preflight so that
    // wildcard rejection happens before any side effect (account-key gen).
    check_wildcard_compatible(&args.domains, &challenge_type)?;

    preflight::run(cli, args).await?;

    let mut ctx = RunContext::build(cli, args, challenge_type, cleanup_registry)?;
    ctx.replacing_existing = fs_secure::path_exists(ctx.cert_output).await;

    match renewal::check(&mut ctx).await? {
        renewal::RenewalDecision::Skip => return Ok(()),
        renewal::RenewalDecision::Reissue | renewal::RenewalDecision::Renew => {}
    }

    finalize::check_outputs(&ctx).await?;

    let mut client = account_step::create_or_lookup(&mut ctx).await?;

    if ctx.pre_authorize {
        preauth::preauthorize(&ctx, &mut client).await?;
    }

    let (order, order_url) = order_step::place(&mut ctx, &mut client).await?;

    authorize::authorize(&ctx, &mut client, &order).await?;

    finalize::finalize(&mut ctx, &mut client, order, &order_url).await?;

    Ok(())
}

#[cfg(test)]
mod poll_delay_tests {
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
