use std::fs;
use std::path::{Path, PathBuf};
use tokio::task;

use anyhow::{Context as _, Result};

use crate::cli::Cli;
use crate::fs_secure;
use crate::jws::AccountKey;
use crate::password::{self, Password};

/// Reads a PKCS#8 PEM account key from `path`, decrypting it with `password` if encrypted.
///
/// On Unix, warns when the file has any group or other permission bits set
/// (`0o077`), not only read bits. Also warns when `password` was given but
/// does not protect the key.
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
    let key = AccountKey::from_pkcs8_pem_with_password(&pem, password)
        .with_context(|| format!("failed to load account key from {}", path.display()))?;
    if let Some(problem) = unprotected_reason(&pem, password) {
        tracing::warn!(
            "account key {} is {problem}. To replace it, create a new key with `generate-key` \
             and --account-key-password-file, then switch to it with `key-rollover`.",
            path.display()
        );
    }
    Ok(key)
}

/// Why the password that was given does not protect the key in `pem`, or
/// `None` if it does or none was given.
fn unprotected_reason(pem: &str, password: Option<&str>) -> Option<&'static str> {
    let given = password?;
    if password::is_blank(given) {
        Some("not protected by a password, because the given password is blank")
    } else if password::is_encrypted_pem(pem) {
        None
    } else {
        Some("NOT encrypted, and the given password is ignored")
    }
}

/// The password for the account key, if one was given.
///
/// # Errors
///
/// Fails if `--account-key-password-file` cannot be read.
// NOT cancel-safe: see `PasswordFiles::resolve`.
pub(crate) async fn account_key_password(cli: &Cli) -> Result<Option<Password>> {
    cli.password_files
        .resolve(
            "--account-key-password",
            cli.account_key_password.as_ref(),
            cli.account_key_password_file.as_deref(),
        )
        .await
}

/// Loads the account key that the command line names, with its password.
///
/// # Errors
///
/// Fails if the password file cannot be read or
/// [`load_account_key_with_password`] fails.
// NOT cancel-safe: see `PasswordFiles::resolve`.
pub(crate) async fn load_account_key(cli: &Cli) -> Result<AccountKey> {
    let password = account_key_password(cli).await?;
    load_account_key_with_password(&cli.account_key, password.as_ref().map(Password::expose)).await
}

#[cfg(test)]
#[expect(
    clippy::missing_panics_doc,
    reason = "a test fails by panicking and has no published docs"
)]
mod tests {
    use super::unprotected_reason;

    const UNENCRYPTED: &str = "-----BEGIN PRIVATE KEY-----\nAAAA\n-----END PRIVATE KEY-----\n";
    const ENCRYPTED: &str =
        "-----BEGIN ENCRYPTED PRIVATE KEY-----\nAAAA\n-----END ENCRYPTED PRIVATE KEY-----\n";

    #[test]
    fn warns_unless_the_password_protects_the_key() {
        for (pem, given, expected) in [
            (UNENCRYPTED, None, None),
            (UNENCRYPTED, Some("pw"), Some("NOT encrypted")),
            (UNENCRYPTED, Some(""), Some("blank")),
            (ENCRYPTED, None, None),
            (ENCRYPTED, Some("pw"), None),
            // The key was loaded with it, so anybody can open the file.
            (ENCRYPTED, Some(" "), Some("blank")),
        ] {
            let reason = unprotected_reason(pem, given);
            assert_eq!(reason.is_some(), expected.is_some(), "{pem} {given:?}");
            assert!(
                reason
                    .unwrap_or_default()
                    .contains(expected.unwrap_or_default()),
                "{reason:?}"
            );
        }
    }

    /// Decoding the key only to read its label would leave a copy in memory
    /// that is never erased.
    #[test]
    fn the_label_is_read_without_decoding_the_key() {
        let undecodable = UNENCRYPTED.replace("AAAA", "!not base64!");
        assert!(
            unprotected_reason(&undecodable, Some("pw")).is_some(),
            "the label alone must decide"
        );
    }
}
