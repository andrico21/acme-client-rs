use std::fs;
use std::path::{Path, PathBuf};
use tokio::task;

use anyhow::{Context as _, Result};

use crate::fs_secure;
use crate::jws::AccountKey;

/// Reads a PKCS#8 PEM account key from `path`, decrypting it with `password` if encrypted.
///
/// On Unix, warns when the file has any group or other permission bits set
/// (`0o077`), not only read bits.
///
/// # Errors
///
/// Fails if the file cannot be read (including invalid UTF-8) or the read task
/// panics, the PEM is invalid, an encrypted key has no password or a malformed
/// envelope or fails to decrypt (wrong password or unsupported cipher), or the
/// key is not one of ES256, ES384, ES512, RS256, Ed25519.
// cancel-safe: reads PKCS#8 file from disk + parses. Pure read.
pub(crate) async fn load_account_key_with_password(
    path: &Path,
    password: Option<&str>,
) -> Result<AccountKey> {
    fs_secure::warn_if_world_readable_async(path, "account key").await;
    let path_buf: PathBuf = path.to_path_buf();
    let pem = task::spawn_blocking(move || {
        fs::read_to_string(&path_buf)
            .with_context(|| format!("failed to read account key from {}", path_buf.display()))
            .map(zeroize::Zeroizing::new)
    })
    .await
    .context("account-key read task panicked")??;
    AccountKey::from_pkcs8_pem_with_password(&pem, password)
        .with_context(|| format!("failed to load account key from {}", path.display()))
}

/// SEC-08: resolves the account-key password from `inline` or else the first line of `file`.
///
/// `inline` takes precedence over `file` and is used verbatim, even if empty.
/// The file's first line is trimmed; a missing or empty trimmed first line,
/// with no `inline`, yields `None` (unencrypted-key path).
///
/// On Unix, warns when `file` has any group or other permission bits set
/// (`0o077`), not only read bits.
///
/// # Errors
///
/// Fails if `file` is given and cannot be read (including invalid UTF-8) or its
/// blocking read task panics.
// cancel-safe: reads password-file from disk or returns inline value. Pure read.
pub(crate) async fn resolve_account_key_password(
    inline: Option<&str>,
    file: Option<&Path>,
) -> Result<Option<secrecy::SecretString>> {
    if let Some(pw) = inline {
        return Ok(Some(secrecy::SecretString::from(pw.to_owned())));
    }
    if let Some(path) = file {
        fs_secure::warn_if_world_readable_async(path, "password").await;
        let path_buf: PathBuf = path.to_path_buf();
        let content = task::spawn_blocking(move || {
            fs::read_to_string(&path_buf)
                .with_context(|| {
                    format!(
                        "failed to read account-key password file: {}",
                        path_buf.display()
                    )
                })
                .map(zeroize::Zeroizing::new)
        })
        .await
        .context("password-file read task panicked")??;
        let pw = content
            .lines()
            .next()
            .map(|line| line.trim().to_owned())
            .filter(|text| !text.is_empty());
        return Ok(pw.map(secrecy::SecretString::from));
    }
    Ok(None)
}

/// Refuses a password file whose first line was blank when no inline password was given.
///
/// `password` is the resolved password and `option` names the CLI flag used in
/// the error message.
///
/// # Errors
///
/// Fails when `password` is `None` and `password_file` is `Some`, naming the
/// file.
pub(crate) fn refuse_blank_password_file(
    password: Option<&secrecy::SecretString>,
    password_file: Option<&Path>,
    option: &str,
) -> Result<()> {
    if password.is_none()
        && let Some(path) = password_file
    {
        anyhow::bail!(
            "{option} {} has no password on its first line",
            path.display()
        );
    }
    Ok(())
}
