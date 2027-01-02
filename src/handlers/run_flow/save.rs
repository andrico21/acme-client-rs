//! Put a new certificate and its private key in place.
//!
//! The key is written to a temporary file before the CA issues the certificate,
//! and the certificate to another one before anything is replaced. So a full
//! disk costs neither the old files nor the new key. Then the key is replaced,
//! and last the certificate. The old key is kept as a backup until both are in
//! place.

use std::fs;
use std::io::{self, Write as _};
use std::path::{Path, PathBuf};

use anyhow::{Context as _, Result};
use tokio::task;

use super::RunContext;
use super::finalize::{Issued, shell_quote};
use super::key_backup;
use super::key_file::KeyFile;
use crate::cleanup::{CleanupAction, CleanupHandle};
use crate::fs_secure::{self, Overwrite};
use crate::path_guard;
use crate::public_key;

/// How the certificate file is written. Tests pass one that fails.
type CertWriter = fn(&Path, &[u8]) -> io::Result<()>;

/// The new private key under a temporary name, while the CA issues the
/// certificate. Ctrl-C deletes it until the CSR is sent.
#[must_use = "delete it or keep it"]
pub(super) struct NewKey {
    /// The file, unless the key file is kept.
    path: Option<PathBuf>,
    /// What Ctrl-C does.
    on_ctrl_c: Option<CleanupHandle>,
}

impl NewKey {
    /// The file, or `None` if the key file is kept.
    pub(super) fn path(&self) -> Option<&Path> {
        self.path.as_deref()
    }

    /// Call this before the CSR is sent. From then on, Ctrl-C does not delete
    /// the file any more and logs `notice` instead.
    ///
    /// Returns `false` if Ctrl-C was faster. The key is gone then, so the CSR
    /// must not be sent.
    #[must_use = "the key may be gone"]
    pub(super) fn protect(&mut self, ctx: &RunContext<'_>, notice: String) -> bool {
        let action = CleanupAction::Notice(notice);
        if let Some(handle) = &self.on_ctrl_c {
            return handle.replace(action);
        }
        self.on_ctrl_c = Some(ctx.cleanup_registry.register(action));
        true
    }

    /// Delete the file: there is certainly no certificate for the key.
    pub(super) fn delete(self) {
        if let Some(path) = self.keep() {
            fs_secure::remove_temp_file(&path);
        }
    }

    /// Leave the file where it is. From now on Ctrl-C does nothing.
    pub(super) fn keep(self) -> Option<PathBuf> {
        if let Some(handle) = self.on_ctrl_c {
            handle.complete();
        }
        self.path
    }
}

/// Write the new private key in full to a temporary file, unless the key file
/// is kept as it is (`--reuse-key`).
///
/// # Errors
///
/// Fails if the file cannot be written, if the key file must not be replaced,
/// or if the blocking task panics.
// NOT cancel-safe: can leave the temporary file, which holds the key.
pub(super) async fn stage_key(
    ctx: &RunContext<'_>,
    key_file: KeyFile,
    key_bytes: zeroize::Zeroizing<Vec<u8>>,
) -> Result<NewKey> {
    let overwrite = match key_file {
        KeyFile::Create => Overwrite::Forbid,
        KeyFile::Replace => Overwrite::Allow,
        KeyFile::Keep => {
            return Ok(NewKey {
                path: None,
                on_ctrl_c: None,
            });
        }
    };
    let key = ctx.key_output.to_path_buf();
    let path =
        task::spawn_blocking(move || fs_secure::stage_secret_file(&key, &key_bytes, overwrite))
            .await
            .context("key write task panicked")?
            .with_context(|| {
                format!(
                    "failed to write private key to {}, so no certificate was issued",
                    ctx.key_output.display()
                )
            })?;
    let action = CleanupAction::TempFile(path.clone());
    let handle = ctx.cleanup_registry.register(action);
    Ok(NewKey {
        path: Some(path),
        on_ctrl_c: Some(handle),
    })
}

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

/// Put the private key and the certificate in place.
///
/// If the process is killed, `key_backup::settle` repairs the files at the
/// start of the next run. Without an old key there is no backup, so a first
/// issuance that is killed leaves a key that only `--force` replaces.
///
/// # Errors
///
/// Fails if one of the files cannot be saved. The new key is never deleted
/// then. The error says where all files are, and what state the old ones are in.
// NOT cancel-safe: the files are replaced one after the other.
pub(super) async fn persist_pair(
    ctx: &RunContext<'_>,
    key_file: KeyFile,
    new_key: NewKey,
    cert: &Issued,
    write_cert: CertWriter,
) -> Result<()> {
    let save = Save {
        key: ctx.key_output.to_path_buf(),
        cert: ctx.cert_output.to_path_buf(),
        key_file,
        new_key: new_key.path().map(Path::to_path_buf),
        issued: cert.clone(),
        write_cert,
    };
    let result = task::spawn_blocking(move || save.run())
        .await
        .context("save task panicked");
    drop(new_key.keep());
    result?
}

/// Everything needed to save one certificate and its key.
struct Save {
    /// `--key-output`.
    key: PathBuf,
    /// `--cert-output`.
    cert: PathBuf,
    /// What to do with the key file.
    key_file: KeyFile,
    /// The new key under its temporary name, unless the key file is kept.
    new_key: Option<PathBuf>,
    /// The new certificate.
    issued: Issued,
    /// Writes the certificate file.
    write_cert: CertWriter,
}

impl Save {
    /// Save both files, or put the old ones back.
    ///
    /// # Errors
    ///
    /// See [`persist_pair`].
    fn run(&self) -> Result<()> {
        // Nothing is replaced unless there is room for the new certificate:
        // overwriting the old one would destroy it.
        let staged_cert = self
            .stage_cert()
            .map_err(|error| self.not_saved(&error, None, "No other file was changed."))?;
        let new_cert = staged_cert.as_deref();
        let has_backup = self
            .back_up_key()
            .map_err(|error| self.not_saved(&error, new_cert, "No other file was changed."))?;
        let old_cert = self.old_cert();
        let Err(error) = self.replace() else {
            if let Some(path) = new_cert {
                fs_secure::remove_temp_file(path);
            }
            if let Err(warning) = key_backup::delete(&self.key) {
                tracing::warn!("{warning:#}. Delete it yourself.");
            }
            return Ok(());
        };
        let old_files = match self.restore(old_cert.as_deref(), has_backup) {
            Ok(true) => "The old certificate and key were restored.",
            Ok(false) => "",
            Err(warning) => {
                tracing::warn!("Could not restore the old certificate and key: {warning:#}");
                ""
            }
        };
        Err(self.not_saved(&error, new_cert, old_files))
    }

    /// The content of the certificate file, if there is a complete one.
    fn old_cert(&self) -> Option<Vec<u8>> {
        match fs::read(&self.cert) {
            Ok(bytes) => Some(bytes).filter(|pem| !public_key::is_cut_off(pem)),
            Err(error) => {
                if error.kind() != io::ErrorKind::NotFound {
                    tracing::warn!(
                        "cannot read the old certificate {}, so it cannot be restored: {error}",
                        self.cert.display()
                    );
                }
                None
            }
        }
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
            if !written.as_ref().is_err_and(fs_secure::is_denied) {
                return written.map(Some).with_context(|| {
                    format!("failed to write certificate to {}", self.cert.display())
                });
            }
        }
        Ok(None)
    }

    /// Keep the old key, if it is going to be replaced. Returns whether there
    /// is a new backup of it.
    ///
    /// # Errors
    ///
    /// Fails if there is an old key and no backup of it can be made, or if
    /// there is an old key now although there was none when this run started.
    fn back_up_key(&self) -> Result<bool> {
        match self.key_file {
            KeyFile::Create => fs_secure::refuse_existing(&self.key).map(|()| false),
            KeyFile::Replace => key_backup::create(&self.key),
            KeyFile::Keep => Ok(false),
        }
    }

    /// Replace the key, then the certificate.
    ///
    /// # Errors
    ///
    /// Fails if one of them cannot be replaced. Anything may have been changed
    /// then.
    fn replace(&self) -> Result<()> {
        match &self.new_key {
            Some(new_key) => fs_secure::install(new_key, &self.key).with_context(|| {
                format!("failed to write private key to {}", self.key.display())
            })?,
            None => fs_secure::ensure_secret_perms(&self.key)
                .with_context(|| format!("failed to re-assert 0600 on {}", self.key.display()))?,
        }
        (self.write_cert)(&self.cert, self.issued.pem.as_bytes())
            .with_context(|| format!("failed to write certificate to {}", self.cert.display()))
    }

    /// Put the old certificate and key back, and give the new key its temporary
    /// name again. Returns `false` if there was no old pair.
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
            // The new key gets its temporary name again, if it was installed.
            let kept = self
                .new_key
                .clone()
                .filter(|path| !path.exists())
                .unwrap_or_else(|| key_backup::replaced_path(&self.key));
            key_backup::restore(&self.key, &kept)?;
        }
        Ok(true)
    }

    /// Say why the pair could not be saved, where all files are and how to put
    /// the new ones in place. `new_cert` is the temporary file with the new
    /// certificate, and `old_files` says what happened to the old files.
    fn not_saved(
        &self,
        error: &anyhow::Error,
        new_cert: Option<&Path>,
        old_files: &str,
    ) -> anyhow::Error {
        let quote = |path: &Path| shell_quote(&path.display().to_string());
        let mut found = vec![format!("certificate URL: {}", self.issued.url)];
        // The new key has its temporary name, unless it was installed.
        let new_key = self.new_key.as_deref().filter(|path| path.exists());
        found.push(format!(
            "its private key: {}",
            new_key.unwrap_or(&self.key).display()
        ));
        let move_key = new_key.map(|path| format!("mv {} {}", quote(path), quote(&self.key)));
        let mut commands = Vec::new();
        if let Some(path) = new_cert {
            found.insert(0, format!("new certificate: {}", path.display()));
            let from = quote(path);
            commands.push(format!("cp {from} {} && rm {from}", quote(&self.cert)));
        } else {
            commands.push(self.issued.recovery.clone());
        }
        commands.extend(move_key);
        let backup = key_backup::path_for(&self.key);
        let has_backup = key_backup::exists(&self.key);
        if has_backup {
            found.push(format!("old private key: {}", backup.display()));
        }
        let mut text = format!(
            "the certificate was issued but could not be saved: {error:#}\n{old_files}{}\
             Nothing was deleted:\n  {}\n\
             Fix the problem first. Then put the new files in place:\n  {}\n",
            if old_files.is_empty() { "" } else { " " },
            found.join("\n  "),
            commands.join(" &&\n  "),
        );
        if new_cert.is_some() {
            text.push_str("You can also download the certificate again:\n  ");
            text.push_str(&self.issued.recovery);
            text.push('\n');
        }
        text.push_str(
            "Add any other global options that you normally use to the `download-cert` command.\n",
        );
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
