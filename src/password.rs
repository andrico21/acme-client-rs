//! Passwords that protect private keys, and where they come from.
//!
//! One rule for account keys and certificate keys: a blank password is an
//! error if a new key would be protected with it, and a warning if a key is
//! loaded with it.

use crate::fs_secure;
use alloc::collections::BTreeMap;
use anyhow::{Context as _, Result};
use secrecy::{ExposeSecret as _, SecretString};
use std::path::{Path, PathBuf};
use tokio::fs::read_to_string;
use tokio::sync::Mutex;

/// The password files that this process has read. Each one is read only once,
/// because it can be a pipe.
#[derive(Default)]
pub(crate) struct PasswordFiles(Mutex<BTreeMap<PathBuf, SecretString>>);

impl PasswordFiles {
    /// The password from `option` (`inline`) or `<option>-file` (`file`), or
    /// `None` if neither was given. An inline password is used as it is; a
    /// file gives its first line without surrounding whitespace.
    ///
    /// On Unix, warns when `file` has any group or other permission bits set
    /// (`0o077`), not only read bits.
    ///
    /// # Errors
    ///
    /// Fails if `file` cannot be read (including invalid UTF-8).
    // NOT cancel-safe: dropping it while it reads a pipe loses the password.
    pub(crate) async fn resolve(
        &self,
        option: &str,
        inline: Option<&SecretString>,
        file: Option<&Path>,
    ) -> Result<Option<Password>> {
        if let Some(secret) = inline {
            return Ok(Some(Password {
                secret: secret.clone(),
                origin: option.to_owned(),
            }));
        }
        let Some(path) = file else {
            return Ok(None);
        };
        Ok(Some(Password {
            secret: self.first_line(path).await?,
            origin: format!("the first line of {option}-file {}", path.display()),
        }))
    }

    /// The trimmed first line of `path`, from memory if it was read before.
    ///
    /// # Errors
    ///
    /// Fails if `path` cannot be read (including invalid UTF-8).
    // NOT cancel-safe: see `resolve`.
    async fn first_line(&self, path: &Path) -> Result<SecretString> {
        let mut known = self.0.lock().await;
        if let Some(secret) = known.get(path) {
            return Ok(secret.clone());
        }
        fs_secure::warn_if_world_readable_async(path, "password").await;
        let content = zeroize::Zeroizing::new(
            read_to_string(path)
                .await
                .with_context(|| format!("failed to read password file: {}", path.display()))?,
        );
        let secret = SecretString::from(content.lines().next().unwrap_or_default().trim());
        drop(known.insert(path.to_path_buf(), secret.clone()));
        drop(known);
        Ok(secret)
    }
}

/// A password for a private key.
pub(crate) struct Password {
    /// The password itself. It can be blank.
    secret: SecretString,
    /// Where it was given, for error messages.
    origin: String,
}

impl Password {
    /// The password, still wrapped.
    pub(crate) const fn secret(&self) -> &SecretString {
        &self.secret
    }

    /// The password in clear text.
    pub(crate) fn expose(&self) -> &str {
        self.secret.expose_secret()
    }

    /// Refuses a blank password for a key that is about to be created or put
    /// into use.
    ///
    /// # Errors
    ///
    /// Fails if the password is empty or only whitespace, naming its option.
    pub(crate) fn refuse_blank(&self) -> Result<()> {
        anyhow::ensure!(
            !is_blank(self.expose()),
            "{} is blank and would not protect the key. Set a password, or remove the option \
             and its environment variable to keep the key unencrypted",
            self.origin
        );
        Ok(())
    }
}

/// Whether `password` protects nothing: it is empty or only whitespace.
pub(crate) fn is_blank(password: &str) -> bool {
    password.trim().is_empty()
}

/// Whether `pem` is an encrypted PKCS#8 key. Reads only the label: decoding
/// an unencrypted key here would leave a copy of it in memory.
pub(crate) fn is_encrypted_pem(pem: &str) -> bool {
    pem.contains("-----BEGIN ENCRYPTED PRIVATE KEY-----")
}
