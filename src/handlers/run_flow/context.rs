//! State shared by the phases of `run`.

use crate::cleanup::CleanupRegistry;
use crate::cli::{CertKeyAlgorithm, Cli, OutputFormat, RunArgs};
use crate::client::AcmeClient;
use crate::dns_check::DnsChecker;
use crate::dns_check::Dnssec;
use crate::types::{ChallengeType, Identifier};
use alloc::sync::Arc;
use anyhow::{Context as _, Result};
use core::num::NonZeroUsize;
use std::path::Path;
use tokio::sync::OnceCell;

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
            .map(|domain| Identifier::from_str_auto(domain).map(|id| id.value_str().into_owned()))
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
