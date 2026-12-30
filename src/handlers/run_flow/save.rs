//! Put a new certificate and its private key in place.
//!
//! Both are first written in full to temporary files, so a full disk is found
//! before anything is replaced. Then the key is replaced, and last the
//! certificate. The old key is kept as a backup until both are in place.

use std::fs;
use std::io::{self, ErrorKind, Write as _};
use std::path::{Path, PathBuf};

use anyhow::{Context as _, Result};
use tokio::task;

use super::RunContext;
use super::finalize::{Issued, shell_quote};
use super::key_backup::{self, OldKey};
use super::key_file::KeyFile;
use crate::fs_secure::{self, Overwrite};
use crate::path_guard;
use crate::public_key;

/// How the certificate file is written. Tests pass one that fails.
type CertWriter = fn(&Path, &[u8]) -> io::Result<()>;

/// Replace the content of the certificate file and flush it to disk.
///
/// The file is not replaced by another one: it can be mounted on its own, and
/// its owner, mode, access list and links must stay.
///
/// # Errors
///
/// Fails if the file cannot be opened, written or flushed.
pub(super) fn overwrite(path: &Path, pem: &[u8]) -> io::Result<()> {
    let mut file = fs::File::create(path)?;
    file.write_all(pem)?;
    fs_secure::sync(&file)
}

/// Save the private key and the certificate. Returns whether the key file was
/// kept as it is (`--reuse-key`).
///
/// If the process is killed, `key_backup::settle` repairs the files at the
/// start of the next run. Without an old key there is no backup, so a first
/// issuance that is killed leaves a key that only `--force` replaces.
///
/// # Errors
///
/// Fails if one of the files cannot be saved. The error says whether the old
/// files were restored, or where the new ones are.
// NOT cancel-safe: the files are replaced one after the other.
pub(super) async fn persist_pair(
    ctx: &RunContext<'_>,
    key_bytes: zeroize::Zeroizing<Vec<u8>>,
    cert: &Issued,
    write_cert: CertWriter,
) -> Result<bool> {
    let save = Save {
        key: ctx.key_output.to_path_buf(),
        cert: ctx.cert_output.to_path_buf(),
        key_file: ctx.key_file,
        issued: cert.clone(),
        write_cert,
    };
    task::spawn_blocking(move || save.run(&key_bytes))
        .await
        .context("save task panicked")??;
    Ok(ctx.key_file == KeyFile::Keep)
}

/// Everything needed to save one certificate and its key.
struct Save {
    /// `--key-output`.
    key: PathBuf,
    /// `--cert-output`.
    cert: PathBuf,
    /// What to do with the key file.
    key_file: KeyFile,
    /// The new certificate.
    issued: Issued,
    /// Writes the certificate file.
    write_cert: CertWriter,
}

/// The new files under temporary names.
struct Staged {
    /// The private key, unless the key file is kept.
    key: Option<PathBuf>,
    /// The certificate, unless no directory for it is writable.
    cert: Option<PathBuf>,
}

impl Staged {
    /// Delete the files that are still there.
    fn delete(&self) {
        for path in [&self.key, &self.cert].into_iter().flatten() {
            fs_secure::remove_temp_file(path);
        }
    }
}

impl Save {
    /// Save both files, or put the old ones back.
    ///
    /// # Errors
    ///
    /// See [`persist_pair`].
    fn run(&self, key_bytes: &[u8]) -> Result<()> {
        let old_cert = self.old_cert();
        let staged = self
            .stage(key_bytes)
            .context("no file was changed, but the new certificate is lost")?;
        // Holds a lock until this function returns.
        let old_key = match self.back_up_key() {
            Ok(old_key) => old_key,
            Err(error) => {
                staged.delete();
                return Err(error);
            }
        };
        let Err(error) = self.replace(&staged) else {
            staged.delete();
            if let Err(warning) = key_backup::delete(&self.key) {
                tracing::warn!("{warning:#}. Delete it yourself.");
            }
            return Ok(());
        };
        let has_backup = old_key.as_ref().is_some_and(OldKey::is_backed_up);
        match self.restore(old_cert.as_deref(), has_backup) {
            Ok(true) => {
                staged.delete();
                return Err(error.context("the old certificate and key were restored"));
            }
            Ok(false) => {}
            Err(warning) => {
                tracing::warn!("Could not restore the old certificate and key: {warning:#}");
            }
        }
        Err(self.not_saved(&error, &staged))
    }

    /// The content of the certificate file, if there is a complete one.
    fn old_cert(&self) -> Option<Vec<u8>> {
        fs::read(&self.cert)
            .ok()
            .filter(|content| !public_key::is_cut_off(content))
    }

    /// Write both new files in full, without a change to the old ones.
    ///
    /// # Errors
    ///
    /// Fails if a file cannot be written, or if the key must not be replaced.
    fn stage(&self, key_bytes: &[u8]) -> Result<Staged> {
        let mode = match self.key_file {
            KeyFile::Create => Some(Overwrite::Forbid),
            KeyFile::Replace => Some(Overwrite::Allow),
            KeyFile::Keep => None,
        };
        let key = mode
            .map(|overwrite| fs_secure::stage_secret_file(&self.key, key_bytes, overwrite))
            .transpose()
            .with_context(|| format!("failed to write private key to {}", self.key.display()))?;
        let mut staged = Staged { key, cert: None };
        match self.stage_cert() {
            Ok(cert) => staged.cert = cert,
            Err(error) => {
                staged.delete();
                return Err(error.context(format!(
                    "failed to write certificate to {}",
                    self.cert.display()
                )));
            }
        }
        Ok(staged)
    }

    /// Write the new certificate to a temporary file next to the real one. If
    /// only the file itself is writable, use the directory of the key instead,
    /// and `None` if that is not writable either.
    ///
    /// # Errors
    ///
    /// Fails if the file cannot be written for another reason.
    fn stage_cert(&self) -> Result<Option<PathBuf>> {
        let real = path_guard::real_path(&self.cert)?;
        for path in [real.as_path(), &self.key] {
            let written = fs_secure::write_temp_file_for(path, self.issued.pem.as_bytes());
            let is_denied = written.as_ref().is_err_and(|error| {
                error
                    .root_cause()
                    .downcast_ref::<io::Error>()
                    .is_some_and(|cause| {
                        matches!(
                            cause.kind(),
                            ErrorKind::PermissionDenied | ErrorKind::ReadOnlyFilesystem
                        )
                    })
            });
            if !is_denied {
                return written.map(Some);
            }
        }
        Ok(None)
    }

    /// Keep the old key as a backup, if it is going to be replaced.
    ///
    /// # Errors
    ///
    /// Fails if there is an old key and no backup of it can be made.
    fn back_up_key(&self) -> Result<Option<OldKey>> {
        (self.key_file == KeyFile::Replace)
            .then(|| key_backup::create(&self.key))
            .transpose()
    }

    /// Replace the key, then the certificate.
    ///
    /// # Errors
    ///
    /// Fails if one of them cannot be replaced. Anything may have been changed
    /// then.
    fn replace(&self, staged: &Staged) -> Result<()> {
        match &staged.key {
            Some(key) => fs_secure::install(key, &self.key).with_context(|| {
                format!("failed to write private key to {}", self.key.display())
            })?,
            None => fs_secure::ensure_secret_perms(&self.key)
                .with_context(|| format!("failed to re-assert 0600 on {}", self.key.display()))?,
        }
        (self.write_cert)(&self.cert, self.issued.pem.as_bytes())
            .with_context(|| format!("failed to write certificate to {}", self.cert.display()))
    }

    /// Put the old certificate and key back. Returns `false` if there was no
    /// old pair.
    ///
    /// The certificate goes first: if that fails, the new key must stay,
    /// because only it belongs to a certificate that can still be saved.
    ///
    /// # Errors
    ///
    /// Fails if one of them cannot be put back.
    fn restore(&self, old_cert: Option<&[u8]>, has_backup: bool) -> Result<bool> {
        let keeps_key = self.key_file == KeyFile::Keep;
        let Some(old) = old_cert.filter(|_| has_backup || keeps_key) else {
            return Ok(false);
        };
        // A file that could not even be opened is unchanged. Writing it would
        // fail again and keep the key from being restored.
        if !fs::read(&self.cert).is_ok_and(|current| current == old) {
            overwrite(&self.cert, old)
                .with_context(|| format!("failed to write {}", self.cert.display()))?;
        }
        if has_backup {
            key_backup::restore(&self.key)?;
        }
        Ok(true)
    }

    /// Say why the pair could not be saved, where all files are and how to put
    /// the new ones in place.
    fn not_saved(&self, error: &anyhow::Error, staged: &Staged) -> anyhow::Error {
        let quote = |path: &Path| shell_quote(&path.display().to_string());
        let mut found = Vec::new();
        let mut commands = Vec::new();
        // It is still there only if the key could not be replaced.
        match staged.key.as_deref().filter(|path| path.exists()) {
            Some(path) => {
                found.push(format!("its private key: {}", path.display()));
                commands.push(format!("mv {} {}", quote(path), quote(&self.key)));
            }
            None => found.push(format!("its private key: {}", self.key.display())),
        }
        if let Some(path) = &staged.cert {
            found.insert(0, format!("new certificate: {}", path.display()));
            let from = quote(path);
            commands.push(format!("cp {from} {} && rm {from}", quote(&self.cert)));
        }
        let backup = key_backup::path_for(&self.key);
        let has_backup = key_backup::exists(&self.key);
        if has_backup {
            found.push(format!("old private key: {}", backup.display()));
        }
        let mut text = format!(
            "the certificate was issued but could not be saved: {error:#}\n\
             Nothing was deleted:\n  {}\n\
             Fix the problem first.",
            found.join("\n  ")
        );
        if !commands.is_empty() {
            text.push_str(" Then put the new files in place:\n  ");
            text.push_str(&commands.join("\n  "));
            text.push_str("\nYou can also download the certificate again.");
        }
        text.push_str(
            " This command does that; add any other global options you normally use:\n  ",
        );
        text.push_str(&self.issued.recovery);
        text.push('\n');
        if has_backup {
            text.push_str(
                "The next run then deletes the old private key. To use the old key again \
                 instead, put its certificate back and run:\n",
            );
            text.push_str(
                &format_args!("  mv {} {}\n", quote(&backup), quote(&self.key)).to_string(),
            );
        }
        anyhow::Error::msg(text)
    }
}
