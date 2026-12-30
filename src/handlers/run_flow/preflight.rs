//! Pre-flight validation and side-effects for the `run` subcommand.
//!
//! Runs *before* `RunContext` is built. Validates hooks, optionally
//! auto-generates the account key on first use (`--generate-account-key-if-missing`),
//! and refuses to replace a key that is not known to belong to the certificate
//! at `--cert-output`, unless `--force` is set.
//!
//! Wildcard / challenge-type compatibility is checked by the caller *before*
//! invoking this module so that wildcard rejection happens before any
//! side-effect (e.g. account-key file creation).

use crate::fs_secure;
use crate::hook_check;
use crate::path_guard;
use anyhow::{Context as _, Result};
use tracing::info;

use crate::account_key::account_key_password;
use crate::cli::{Cli, RunArgs};
use crate::handlers::account::cmd_generate_key;

use super::key_file::{self, KeyFile};

/// Runs preflight checks and side effects for `run` before `RunContext` is built.
///
/// Guards `--cert-output`, `--key-output`, and `--challenge-dir` with
/// `path_guard::check`, checks that both outputs and the account key are
/// different files, validates hooks, decides what may happen to the file at
/// `--key-output`, and optionally generates the account key at `--account-key`
/// when `--generate-account-key-if-missing` is set and the key is missing.
/// Never contacts the CA.
///
/// # Errors
///
/// Fails if `path_guard::check` refuses `--cert-output`, `--key-output`, or
/// `--challenge-dir` (system location, system filesystem such as `/proc` or
/// `/sys`, a `.ssh` component, an empty path, or a symlink loop; Linux only),
/// if two of the three files are the same, if a configured hook cannot be resolved or inspected (Unix only), if hook
/// violations are found without `--unsafe-hooks`, if `key_file::check` refuses
/// to replace the existing key, or if auto-generating the account key is
/// refused for a blank password or fails to generate, encrypt, or write it.
// NOT cancel-safe: writes account-key file via cmd_generate_key.
pub(super) async fn run(cli: &Cli, args: &RunArgs) -> Result<KeyFile> {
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
    path_guard::check_distinct(
        &cli.account_key,
        &[
            ("--cert-output", &args.cert_output),
            ("--key-output", &args.key_output),
        ],
    )
    .await?;

    hook_check::validate_all_hooks(
        &[
            ("dns_hook", args.dns_hook.as_deref()),
            ("on_challenge_ready", args.on_challenge_ready.as_deref()),
            ("on_cert_issued", args.on_cert_issued.as_deref()),
        ],
        cli.unsafe_hooks,
    )?;

    let key_file = key_file::check(cli, args).await?;

    if args.generate_account_key_if_missing && !fs_secure::path_exists(&cli.account_key).await {
        info!(
            "--generate-account-key-if-missing set and {} does not exist: generating {} account key",
            cli.account_key.display(),
            args.account_key_algorithm,
        );
        let password = account_key_password(cli)
            .await
            .context("failed to auto-generate account key")?;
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

    Ok(key_file)
}
