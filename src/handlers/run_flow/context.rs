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
    /// Global CLI options shared by all subcommands.
    pub cli: &'ctx Cli,
    /// Parsed challenge type selected for this run.
    pub challenge_type: ChallengeType,
    /// Port the standalone HTTP-01 server binds to; the CA still validates on port 80.
    pub http_port: u16,
    /// Directory for HTTP-01 token files; `None` starts the standalone server.
    pub challenge_dir: Option<&'ctx Path>,
    /// DNS hook script invoked with `ACME_ACTION=create|cleanup`; `None` uses manual DNS handling.
    pub dns_hook: Option<&'ctx Path>,
    /// Seconds to wait for DNS TXT propagation; `None` skips propagation polling
    /// and, without `dns_hook`, waits for Enter unless silent.
    pub dns_wait: Option<u64>,
    /// Maximum number of concurrent DNS propagation checks (always non-zero).
    pub dns_propagation_concurrency: NonZeroUsize,
    /// Seconds to wait for challenge authorization validation.
    pub challenge_timeout: u64,
    /// Path where the issued certificate PEM is saved.
    pub cert_output: &'ctx Path,
    /// Path where the private key PEM is saved.
    pub key_output: &'ctx Path,
    /// Existing unencrypted PKCS#8 PEM key to reuse in the CSR; `None` generates a fresh key.
    pub reuse_key: Option<&'ctx Path>,
    /// Renewal threshold in days: skip when the existing certificate has more than this left; `None` disables the check.
    pub days: Option<u32>,
    /// Password used to encrypt the saved private key; `None` falls back to
    /// `key_password_file`, and the key is stored unencrypted when neither is set.
    pub key_password: Option<secrecy::SecretString>,
    /// File whose first line, trimmed, is the private-key encryption password;
    /// `None` uses no file, and a blank first line yields no password.
    pub key_password_file: Option<&'ctx Path>,
    /// Script run after a dns-01, dns-persist-01, or tls-alpn-01 challenge is
    /// provisioned, before the CA validates it (not run for http-01); `None`
    /// disables it.
    pub on_challenge_ready: Option<&'ctx Path>,
    /// Script run after the certificate and key are saved; `None` disables it.
    pub on_cert_issued: Option<&'ctx Path>,
    /// External Account Binding key identifier; `None` when EAB is not configured.
    pub eab_kid: Option<&'ctx str>,
    /// Base64url-encoded External Account Binding HMAC key; `None` when EAB is not configured.
    pub eab_hmac_key: Option<secrecy::SecretString>,
    /// Whether to pre-authorize identifiers via `newAuthz` before creating the order.
    pub pre_authorize: bool,
    /// Whether to use ACME Renewal Information (RFC 9773) to decide renewal timing.
    pub ari: bool,
    /// Whether to reissue when requested domains differ from the existing certificate's SANs instead of skipping.
    pub reissue_on_mismatch: bool,
    /// Whether to print the issued certificate PEM to stdout in text mode.
    pub print_cert: bool,
    /// Policy string included in dns-persist-01 records; `None` omits the policy field.
    pub persist_policy: Option<&'ctx str>,
    /// Unix timestamp in seconds for the dns-persist-01 `persistUntil` field; `None` omits it.
    pub persist_until: Option<u64>,
    /// Algorithm used to generate a new certificate key.
    pub cert_key_alg: CertKeyAlgorithm,
    /// CA certificate profile name sent with the order; `None` uses the CA default.
    pub profile: Option<&'ctx str>,
    /// Whether to overwrite an existing private key even without a certificate; renewal overwrites without it.
    pub force: bool,
    /// `cert_output` existed when the run started, so this run replaces that
    /// certificate and may overwrite its key. Set in `cmd_run`.
    pub replacing_existing: bool,
    /// Contact email address sent in the `newAccount` request as `mailto:`;
    /// `None` omits the contact field.
    pub contact: Option<&'ctx str>,
    /// Registry tracking challenge files, DNS records, and server tasks for rollback.
    pub cleanup_registry: &'ctx CleanupRegistry,

    /// Requested domains normalized to canonical identifier strings.
    pub domains: Vec<String>,
    /// Lazily initialized cache of the DNS resolver used for propagation checks.
    pub dns_checker_cell: OnceCell<Arc<DnsChecker>>,
    /// Whether output is JSON (`cli.output_format == OutputFormat::Json`).
    pub json: bool,
    /// Whether all stdout output is suppressed (`--silent`).
    pub silent: bool,

    /// ARI certificate ID for the order's `replaces` field; `None` when ARI did
    /// not select renewal or the ID could not be computed from the certificate.
    pub ari_cert_id: Option<String>,
    /// ACME client built during the ARI check (when `ari` is set and the existing
    /// certificate loads) and reused by the account step; `None` otherwise.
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
    ///
    /// # Errors
    ///
    /// Fails if any entry in `args.domains` is not a valid identifier: unbalanced
    /// IPv6 brackets, an invalid IP literal, or a DNS name rejected by
    /// `DnsName::parse`.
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
    ///
    /// # Errors
    ///
    /// Fails if resolver construction fails: in `system` mode when the host DNS
    /// configuration cannot be read or built, and in `cached` or `authoritative`
    /// mode when building the public-resolver bootstrap fails.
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
