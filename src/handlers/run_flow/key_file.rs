//! Decide what may happen to the file at `--key-output`.

use std::fs;
use std::path::Path;

use anyhow::{Context as _, Result, bail};
use tokio::task;

use super::key_backup::{self, LastRun};
use crate::cli::{Cli, RunArgs};
use crate::fs_secure::path_exists;
use crate::password::{Password, is_blank};
use crate::path_guard;
use crate::public_key;

/// What this run does with the file at `--key-output`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum KeyFile {
    /// Create it. It must not exist.
    Create,
    /// Replace it, because of `--force` or because it is the key of the
    /// certificate that this run renews.
    Replace,
    /// Leave it as it is: it is the `--reuse-key` file.
    Keep,
}

/// Repair what an interrupted run left, and then [`check`]. Call this only with
/// the lock of [`super::run_lock`].
///
/// # Errors
///
/// Fails if [`settle_last_run`] or [`check`] fails.
// NOT cancel-safe: can move or delete a key backup.
pub(super) async fn repair_and_check(cli: &Cli, args: &RunArgs) -> Result<KeyFile> {
    match settle_last_run(cli, args).await? {
        LastRun::CutOff if !reuses_key_file(args).await? => Ok(KeyFile::Replace),
        LastRun::CutOff | LastRun::Settled => check(cli, args).await,
    }
}

/// Whether `--reuse-key` is the file at `--key-output`.
///
/// # Errors
///
/// Fails if [`path_guard::is_same_file`] fails.
// cancel-safe: only reads.
pub(super) async fn reuses_key_file(args: &RunArgs) -> Result<bool> {
    match &args.reuse_key {
        Some(reused) => path_guard::is_same_file(reused, &args.key_output).await,
        None => Ok(false),
    }
}

/// Decide what to do with the key file, before anything is ordered.
///
/// Only `--force` replaces a key without a proof that it belongs to the
/// certificate at `--cert-output`: it could be in use for something else. The
/// exception is a run that was killed while it wrote the certificate, see
/// [`repair_and_check`].
///
/// # Errors
///
/// Fails if a key exists and there is no certificate, if the two do not belong together, or if they cannot be
/// compared: the certificate is not readable, or the key has an unsupported
/// type, or it is encrypted and `--key-password` or `--key-password-file` is
/// missing, wrong or unreadable.
// NOT cancel-safe: reads the key password, see `PasswordFiles::resolve`.
pub(super) async fn check(cli: &Cli, args: &RunArgs) -> Result<KeyFile> {
    let key = &args.key_output;
    let cert = &args.cert_output;
    if reuses_key_file(args).await? {
        return Ok(KeyFile::Keep);
    }
    if args.force {
        return Ok(KeyFile::Replace);
    }
    if !path_exists(key).await {
        return Ok(KeyFile::Create);
    }
    if !path_exists(cert).await {
        let hint = if args.reuse_key.is_some() {
            "choose another --key-output, or pass --force to overwrite it".to_owned()
        } else {
            format!(
                "pass --reuse-key {} to reuse the key, or --force to overwrite",
                key.display()
            )
        };
        bail!(
            "private key already exists at {} but no certificate found at {}: {hint}",
            key.display(),
            cert.display(),
        );
    }
    let password = key_password(cli, args).await?;
    let belongs = is_key_of(key, cert, password.as_ref())
        .await
        .with_context(|| {
            format!(
                "cannot tell whether the private key {} belongs to the certificate {}. \
                 Pass --force to replace the key anyway",
                key.display(),
                cert.display()
            )
        })?;
    if !belongs {
        bail!(
            "the private key {} does not belong to the certificate {}, so it is not replaced. \
             Check --key-output, or pass --force to replace the key anyway",
            key.display(),
            cert.display()
        );
    }
    if password.is_some_and(|given| is_blank(given.expose())) {
        tracing::warn!(
            "private key {} is not protected by a password, because the given password is blank",
            key.display()
        );
    }
    Ok(KeyFile::Replace)
}

/// The password for the key file, if one was given.
///
/// # Errors
///
/// Fails if the `--key-password-file` cannot be read.
// NOT cancel-safe: see `PasswordFiles::resolve`.
async fn key_password(cli: &Cli, args: &RunArgs) -> Result<Option<Password>> {
    cli.password_files
        .resolve(
            "--key-password",
            args.key_password.as_ref(),
            args.key_password_file.as_deref(),
        )
        .await
}

/// Repair what an interrupted run left, if there is a backup of the key.
///
/// # Errors
///
/// Fails if the key password cannot be read or [`key_backup::settle`] fails.
// NOT cancel-safe: can move or delete the backup.
async fn settle_last_run(cli: &Cli, args: &RunArgs) -> Result<LastRun> {
    let key = args.key_output.clone();
    let cert = args.cert_output.clone();
    let force = args.force;
    if !key_backup::exists(&key) {
        return Ok(LastRun::Settled);
    }
    let password = key_password(cli, args).await?;
    task::spawn_blocking(move || {
        key_backup::settle(&key, &cert, password.as_ref().map(Password::expose), force)
    })
    .await
    .context("key backup task panicked")?
}

/// Whether the private key belongs to the certificate.
///
/// # Errors
///
/// Fails if one of the files cannot be read or parsed.
// cancel-safe: only reads.
async fn is_key_of(key: &Path, cert: &Path, password: Option<&Password>) -> Result<bool> {
    let key_path = key.to_path_buf();
    let cert_path = cert.to_path_buf();
    let secret = password.map(|given| given.secret().clone());
    // Decrypting takes tens of milliseconds, so not on the async runtime.
    task::spawn_blocking(move || {
        use secrecy::ExposeSecret as _;
        let cert_pem = fs::read_to_string(&cert_path)
            .with_context(|| format!("failed to read {}", cert_path.display()))?;
        let cert_key = public_key::of_certificate(&cert_pem)
            .with_context(|| format!("{} is not a certificate", cert_path.display()))?;
        key_backup::is_key_for(
            &cert_key,
            &key_path,
            secret.as_ref().map(secrecy::SecretString::expose_secret),
        )
    })
    .await
    .context("key comparison task panicked")?
}
