//! Pre-flight validation and side-effects for the `run` subcommand.
//!
//! Runs *before* `RunContext` is built. Validates hooks, optionally
//! auto-generates the account key on first use (`--generate-account-key-if-missing`),
//! and refuses to start fresh issuance when `--key-output` already points at
//! a file but neither `--reuse-key` nor `--force` is set.
//!
//! Wildcard / challenge-type compatibility is checked by the caller *before*
//! invoking this module so that wildcard rejection happens before any
//! side-effect (e.g. account-key file creation).

use crate::fs_secure;
use crate::hook_check;
use crate::path_guard;
use anyhow::{Context as _, Result};
use tracing::info;

use crate::account_key::resolve_account_key_password;
use crate::cli::{Cli, RunArgs};
use crate::handlers::account::cmd_generate_key;

/// Runs preflight checks and side effects for `run` before `RunContext` is built.
///
/// Guards `--cert-output`, `--key-output`, and `--challenge-dir` with
/// `path_guard::check`, validates hooks, optionally generates the account key
/// at `--account-key` when `--generate-account-key-if-missing` is set and the
/// key is missing, and refuses an existing `--key-output` when `--cert-output`
/// does not exist unless `--reuse-key` or `--force` is set.
///
/// # Errors
///
/// Fails if `path_guard::check` refuses `--cert-output`, `--key-output`, or
/// `--challenge-dir` (system location, system filesystem such as `/proc` or
/// `/sys`, a `.ssh` component, an empty path, or a symlink loop; Linux only),
/// if a configured hook cannot be resolved or inspected (Unix only), if hook
/// violations are found without `--unsafe-hooks`, if auto-generating the
/// account key fails to generate, encrypt, or write it, or if `--cert-output`
/// does not exist while `--key-output` does and neither `--reuse-key` nor
/// `--force` is set.
// NOT cancel-safe: writes account-key file via cmd_generate_key.
pub(super) async fn run(cli: &Cli, args: &RunArgs) -> Result<()> {
    // First, so that not even an account key is created before a refusal.
    for (option, path) in [
        ("--cert-output", Some(&args.cert_output)),
        ("--key-output", Some(&args.key_output)),
        ("--challenge-dir", args.challenge_dir.as_ref()),
    ] {
        if let Some(target) = path {
            path_guard::check(target)
                .await
                .with_context(|| format!("cannot use {option}"))?;
        }
    }

    hook_check::validate_all_hooks(
        &[
            ("dns_hook", args.dns_hook.as_deref()),
            ("on_challenge_ready", args.on_challenge_ready.as_deref()),
            ("on_cert_issued", args.on_cert_issued.as_deref()),
        ],
        cli.unsafe_hooks,
    )?;

    if args.generate_account_key_if_missing && !fs_secure::path_exists(&cli.account_key).await {
        info!(
            "--generate-account-key-if-missing set and {} does not exist: generating {} account key",
            cli.account_key.display(),
            args.account_key_algorithm,
        );
        let password = resolve_account_key_password(
            cli.account_key_password
                .as_ref()
                .map(secrecy::ExposeSecret::expose_secret),
            cli.account_key_password_file.as_deref(),
        )
        .await
        .context("failed to auto-generate account key")?;
        if password.is_none()
            && let Some(path) = cli.account_key_password_file.as_deref()
        {
            anyhow::bail!(
                "failed to auto-generate account key: --account-key-password-file {} has no password on its first line",
                path.display()
            );
        }
        cmd_generate_key(
            &cli.account_key,
            args.account_key_algorithm,
            false,
            cli.output_format,
            cli.silent,
            password.as_ref(),
        )
        .await
        .context("failed to auto-generate account key")?;
    }

    // Pre-flight: on fresh issuance (no existing cert), refuse to start
    // when --key-output already points at a file but neither --reuse-key
    // nor --force is set. Catches the footgun where the CA issues a cert
    // and then fs_secure rejects the key write, orphaning the cert.
    // Renewal paths (cert_output exists) bypass this: renewal::check may
    // decide Skip (no write), and Renew/Reissue replace the existing key
    // without --force (`RunContext::replacing_existing`).
    if !args.force
        && args.reuse_key.is_none()
        && !fs_secure::path_exists(&args.cert_output).await
        && fs_secure::path_exists(&args.key_output).await
    {
        anyhow::bail!(
            "private key already exists at {} but no certificate found at {}: \
             pass --reuse-key {} to reuse the key, or --force to overwrite",
            args.key_output.display(),
            args.cert_output.display(),
            args.key_output.display(),
        );
    }

    Ok(())
}
