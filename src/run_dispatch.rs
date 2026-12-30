//! Dispatch helpers for `main::run`'s multi-argument command arms.
//!
//! Each helper is a thin forwarder that owns the argument marshalling one
//! `Commands` variant needs, keeping `run` a flat one-line-per-arm dispatcher.

use std::path::Path;

use anyhow::Result;
use secrecy::SecretString;

use crate::account_key::{refuse_blank_password_file, resolve_account_key_password};
use crate::cli::{CertKeyAlgorithm, Cli, Commands};
use crate::handlers::{
    cmd_account, cmd_deactivate, cmd_download_cert, cmd_finalize, cmd_generate_config,
    cmd_generate_key, cmd_get_authz, cmd_key_rollover, cmd_list_profiles, cmd_order,
    cmd_poll_order, cmd_pre_authorize, cmd_renewal_info, cmd_respond_challenge, cmd_revoke,
    cmd_serve_http01, cmd_show_dns_persist01, cmd_show_dns01,
};
use crate::jws::KeyAlgorithm;

/// Dispatches the context-free `Commands` variants to their command handlers.
///
/// # Errors
///
/// Fails when the dispatched command fails, or when `ShowConfig` or `Run`
/// reaches this router and is rejected by `unexpected_context_command`.
// NOT cancel-safe: routes to every context-free cmd_*; inherits each one's
// contract. `ShowConfig` and `Run` are handled by `main::run` because they
// need config/matches/cleanup-registry context this router does not carry;
// their arms here are unreachable guards, not a dispatch path.
pub(crate) async fn handle_simple_command(cli: &Cli, command: &Commands) -> Result<()> {
    match command {
        Commands::GenerateConfig => cmd_generate_config(cli.silent),
        Commands::GenerateKey { algorithm, force } => {
            handle_generate_key(cli, *algorithm, *force).await
        }
        Commands::Account {
            contact,
            agree_tos,
            eab_kid,
            eab_hmac_key,
        } => {
            handle_account(
                cli,
                contact,
                *agree_tos,
                eab_kid.as_deref(),
                eab_hmac_key.as_ref(),
            )
            .await
        }
        Commands::Order { domains, profile } => {
            cmd_order(cli, domains.clone(), profile.clone()).await
        }
        Commands::GetAuthz { url } => cmd_get_authz(cli, url).await,
        Commands::RespondChallenge { url } => cmd_respond_challenge(cli, url).await,
        Commands::ServeHttp01 {
            token,
            port,
            challenge_dir,
        } => cmd_serve_http01(cli, token, *port, challenge_dir.as_deref()).await,
        Commands::ShowDns01 { domain, token } => cmd_show_dns01(cli, domain, token).await,
        Commands::ShowDnsPersist01 {
            domain,
            issuer_domain_name,
            persist_policy,
            persist_until,
            agree_tos,
        } => {
            handle_show_dns_persist01(
                cli,
                domain,
                issuer_domain_name,
                persist_policy.as_deref(),
                *persist_until,
                *agree_tos,
            )
            .await
        }
        Commands::Finalize {
            finalize_url,
            cert_key_algorithm,
            key_output,
            key_password,
            key_password_file,
            force,
            domains,
        } => {
            handle_finalize(
                cli,
                FinalizeDispatch {
                    finalize_url,
                    domains: domains.as_slice(),
                    cert_key_algorithm: *cert_key_algorithm,
                    key_output: key_output.as_path(),
                    key_password: key_password.as_ref(),
                    key_password_file: key_password_file.as_deref(),
                    force: *force,
                },
            )
            .await
        }
        Commands::PollOrder { url } => cmd_poll_order(cli, url).await,
        Commands::DownloadCert { url, output } => cmd_download_cert(cli, url, output).await,
        rest @ (Commands::DeactivateAccount
        | Commands::KeyRollover {
            new_key: _,
            new_key_password: _,
            new_key_password_file: _,
            agree_tos: _,
        }
        | Commands::RevokeCert {
            cert_path: _,
            reason: _,
            agree_tos: _,
        }
        | Commands::RenewalInfo { cert_path: _ }
        | Commands::ListProfiles
        | Commands::PreAuthorize {
            domain: _,
            challenge_type: _,
            agree_tos: _,
        }
        | Commands::ShowConfig {
            verbose: _,
            show_secrets: _,
        }
        | Commands::Run(_)) => handle_account_lifecycle_command(cli, rest).await,
    }
}

/// Dispatches account-lifecycle, authorization, profile, and certificate-maintenance commands.
///
/// # Errors
///
/// Fails when the dispatched command fails, or when `ShowConfig`, `Run`, or a
/// command owned by `handle_simple_command` reaches this router.
// NOT cancel-safe: routes to account-lifecycle and certificate-maintenance
// commands; inherits each one's contract. Split from `handle_simple_command`
// only to keep both under the 100-line ceiling.
async fn handle_account_lifecycle_command(cli: &Cli, command: &Commands) -> Result<()> {
    match command {
        Commands::DeactivateAccount => cmd_deactivate(cli).await,
        Commands::KeyRollover {
            new_key,
            new_key_password,
            new_key_password_file,
            agree_tos,
        } => {
            handle_key_rollover(
                cli,
                new_key.as_path(),
                new_key_password.as_ref(),
                new_key_password_file.as_deref(),
                *agree_tos,
            )
            .await
        }
        Commands::RevokeCert {
            cert_path,
            reason,
            agree_tos,
        } => cmd_revoke(cli, cert_path, *reason, *agree_tos).await,
        Commands::RenewalInfo { cert_path } => cmd_renewal_info(cli, cert_path).await,
        Commands::ListProfiles => cmd_list_profiles(cli).await,
        Commands::PreAuthorize {
            domain,
            challenge_type,
            agree_tos,
        } => cmd_pre_authorize(cli, domain, challenge_type, *agree_tos).await,
        Commands::ShowConfig {
            verbose: _,
            show_secrets: _,
        } => unexpected_context_command("show-config"),
        Commands::Run(_) => unexpected_context_command("run"),
        Commands::GenerateConfig
        | Commands::GenerateKey {
            algorithm: _,
            force: _,
        }
        | Commands::Account {
            contact: _,
            agree_tos: _,
            eab_kid: _,
            eab_hmac_key: _,
        }
        | Commands::Order {
            domains: _,
            profile: _,
        }
        | Commands::GetAuthz { url: _ }
        | Commands::RespondChallenge { url: _ }
        | Commands::ServeHttp01 {
            token: _,
            port: _,
            challenge_dir: _,
        }
        | Commands::ShowDns01 {
            domain: _,
            token: _,
        }
        | Commands::ShowDnsPersist01 {
            domain: _,
            issuer_domain_name: _,
            persist_policy: _,
            persist_until: _,
            agree_tos: _,
        }
        | Commands::Finalize {
            finalize_url: _,
            cert_key_algorithm: _,
            key_output: _,
            key_password: _,
            key_password_file: _,
            force: _,
            domains: _,
        }
        | Commands::PollOrder { url: _ }
        | Commands::DownloadCert { url: _, output: _ } => {
            unexpected_context_command("account-lifecycle dispatch")
        }
    }
}

/// Rejects a command that must be handled by `main::run` before simple dispatch.
///
/// # Errors
///
/// Always fails, with a message that `name` must be handled by `main::run`.
fn unexpected_context_command(name: &str) -> Result<()> {
    anyhow::bail!("{name} must be handled by main::run before simple dispatch")
}

/// Resolves the account-key password and generates a key at `cli.account_key`.
///
/// # Errors
///
/// Fails if the password file cannot be read or its first line is blank, key
/// generation or PEM encoding fails, scrypt encryption fails or panics, or the
/// key cannot be written (for example because the file exists and `force` is
/// false).
// cancel-safe before the final `spawn_blocking` write, NOT cancel-safe once it
// is spawned: the detached blocking task may create the secret file after the
// caller has gone away. Inherits `cmd_generate_key`'s contract verbatim.
pub(crate) async fn handle_generate_key(
    cli: &Cli,
    algorithm: KeyAlgorithm,
    force: bool,
) -> Result<()> {
    let fmt = cli.output_format;
    let pw = resolve_account_key_password(
        cli.account_key_password
            .as_ref()
            .map(secrecy::ExposeSecret::expose_secret),
        cli.account_key_password_file.as_deref(),
    )
    .await?;
    refuse_blank_password_file(
        pw.as_ref(),
        cli.account_key_password_file.as_deref(),
        "--account-key-password-file",
    )?;
    cmd_generate_key(
        &cli.account_key,
        algorithm,
        force,
        fmt,
        cli.silent,
        pw.as_ref(),
    )
    .await
}

/// Creates an ACME account, optionally bound with EAB credentials.
///
/// # Errors
///
/// Fails if `build_client` fails, the EAB arguments are incomplete or the HMAC
/// key is not valid base64url, the server requires EAB and none is provided, or
/// account creation fails (network error, missing or invalid account URL, or
/// CA rejection).
// NOT cancel-safe: creates ACME account on CA + EAB binding. Drop after
// POST leaves account registered remotely; caller loses the account URL.
pub(crate) async fn handle_account(
    cli: &Cli,
    contact: &[String],
    agree_tos: bool,
    eab_kid: Option<&str>,
    eab_hmac_key: Option<&SecretString>,
) -> Result<()> {
    cmd_account(
        cli,
        contact.to_vec(),
        agree_tos,
        eab_kid,
        eab_hmac_key.cloned(),
    )
    .await
}

/// Validates inputs and emits DNS-PERSIST-01 TXT record setup instructions.
///
/// # Errors
///
/// Fails if `--domain`, `--issuer-domain-name`, or `--persist-policy` is
/// invalid, `build_client` fails, the account lookup or creation fails, the
/// account URL is still unknown, or the TXT record name/value cannot be built
/// (for example a domain too long for the `_validation-persist.` prefix or an
/// account URL rejected by accounturi validation).
// cancel-safe: prints DNS-PERSIST-01 setup instructions; pure compute + stdout.
pub(crate) async fn handle_show_dns_persist01(
    cli: &Cli,
    domain: &str,
    issuer_domain_name: &str,
    persist_policy: Option<&str>,
    persist_until: Option<u64>,
    agree_tos: bool,
) -> Result<()> {
    cmd_show_dns_persist01(
        cli,
        domain,
        issuer_domain_name,
        persist_policy,
        persist_until,
        agree_tos,
    )
    .await
}

/// Borrowed view of the `Commands::Finalize` fields.
///
/// Exists so [`handle_finalize`] stays within `clippy::too_many_arguments`;
/// `cmd_finalize` itself carries an explicit allow for the same reason.
pub(crate) struct FinalizeDispatch<'ctx> {
    /// URL of the order's finalize endpoint.
    pub finalize_url: &'ctx str,
    /// Domains to include in the CSR, as given on the command line.
    pub domains: &'ctx [String],
    /// Key algorithm for the generated certificate private key.
    pub cert_key_algorithm: CertKeyAlgorithm,
    /// Path where the private key is written.
    pub key_output: &'ctx Path,
    /// Inline key password; `None` uses `key_password_file` or no encryption.
    pub key_password: Option<&'ctx SecretString>,
    /// File whose trimmed first line is the key password, if `key_password` is `None`.
    ///
    /// An empty first line yields no password (no encryption).
    pub key_password_file: Option<&'ctx Path>,
    /// Whether to overwrite an existing key file at `key_output`.
    pub force: bool,
}

/// Validates inputs, generates a CSR, writes the private key, and finalizes the order.
///
/// # Errors
///
/// Fails if the finalize URL is malformed or rejected by the URL policy (scheme,
/// userinfo, length, or private-network policy), a domain is invalid,
/// `build_client` fails, CSR generation or scrypt encryption fails, the password
/// file cannot be read, the key cannot be written (for example because the file
/// exists and `force` is false), or the CA rejects finalization.
// NOT cancel-safe: generates key off-runtime, submits CSR, writes private
// key to disk. Drop between key-write and CSR submission orphans key file;
// drop between submission and exit means caller loses the order URL.
pub(crate) async fn handle_finalize(cli: &Cli, args: FinalizeDispatch<'_>) -> Result<()> {
    cmd_finalize(
        cli,
        args.finalize_url,
        args.domains,
        args.cert_key_algorithm,
        args.key_output,
        args.key_password.cloned(),
        args.key_password_file,
        args.force,
    )
    .await
}

/// Rotates the account key on the CA to the key in `new_key`.
///
/// # Errors
///
/// Fails if the password file cannot be read or its first line is blank, the
/// new key cannot be loaded, `build_client` fails, the account lookup or
/// creation fails, or the CA rejects the key change.
// NOT cancel-safe: rotates account key on CA. Drop after key-change POST
// but before caller saves the new key reference leaves account using new
// key with no local record.
pub(crate) async fn handle_key_rollover(
    cli: &Cli,
    new_key: &Path,
    new_key_password: Option<&SecretString>,
    new_key_password_file: Option<&Path>,
    agree_tos: bool,
) -> Result<()> {
    cmd_key_rollover(
        cli,
        new_key,
        new_key_password.cloned(),
        new_key_password_file,
        agree_tos,
    )
    .await
}

#[cfg(test)]
#[expect(
    clippy::missing_errors_doc,
    clippy::missing_panics_doc,
    clippy::panic_in_result_fn,
    reason = "a test fails by panicking and has no published docs"
)]
mod tests {
    use super::handle_simple_command;
    use crate::account_key::load_account_key_with_password;
    use crate::cli::Cli;
    use anyhow::{Context as _, Result};
    use std::fs;

    #[tokio::test]
    async fn generate_key_refuses_blank_password_file() -> Result<()> {
        let tmp = tempfile::tempdir()?;
        let key_path = tmp.path().join("account.key");
        let password_file = tmp.path().join("password.txt");
        fs::write(&password_file, "\n")?;
        let cli = <Cli as clap::Parser>::try_parse_from([
            "acme-client-rs",
            "--silent",
            "--account-key",
            &key_path.display().to_string(),
            "--account-key-password-file",
            &password_file.display().to_string(),
            "generate-key",
        ])?;

        let err = handle_simple_command(&cli, &cli.command)
            .await
            .err()
            .context("generate-key must refuse a blank password file")?;
        assert!(
            format!("{err:#}").contains("password"),
            "error must mention the blank password: {err:#}"
        );
        assert!(
            !key_path.exists(),
            "no account key may be written for a blank password file"
        );
        Ok(())
    }

    #[tokio::test]
    async fn generate_key_with_password_file_is_encrypted() -> Result<()> {
        let tmp = tempfile::tempdir()?;
        let key_path = tmp.path().join("account.key");
        let password_file = tmp.path().join("password.txt");
        fs::write(&password_file, "hunter2\n")?;
        let cli = <Cli as clap::Parser>::try_parse_from([
            "acme-client-rs",
            "--silent",
            "--account-key",
            &key_path.display().to_string(),
            "--account-key-password-file",
            &password_file.display().to_string(),
            "generate-key",
        ])?;

        handle_simple_command(&cli, &cli.command).await?;
        let pem = fs::read_to_string(&key_path)?;
        assert!(
            pem.starts_with("-----BEGIN ENCRYPTED PRIVATE KEY-----"),
            "generated key must be encrypted: {pem}"
        );
        let key = load_account_key_with_password(&key_path, Some("hunter2")).await?;
        assert!(key.jwk()?.get("kty").is_some(), "key must load");
        Ok(())
    }
}
