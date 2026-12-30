//! The backup of the old private key while `run` replaces both output files.
//!
//! The key and the certificate cannot be replaced in one step. A run that is
//! killed in between leaves the old certificate next to the new key. With the
//! backup, the next run can tell and repair that without `--force`.

use core::fmt::Write as _;
use core::str;
use std::fs::{self, TryLockError};
use std::io::ErrorKind;
use std::path::{Path, PathBuf};

use anyhow::{Context as _, Result, bail, ensure};
use sha2::{Digest as _, Sha256};

use crate::fs_secure;
use crate::public_key::{self, PublicKey};

/// What the last run left at the output paths, after [`settle`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum LastRun {
    /// No backup is left. The key and the certificate are what they were
    /// before the run, or what it saved.
    Settled,
    /// It was killed while it wrote the certificate, so there is no old pair
    /// that could be lost. The backup stays until a new certificate is saved.
    CutOff,
}

/// What a backup is for.
enum Backup {
    /// The key belongs to the certificate: only deleting the backup is left.
    Stale,
    /// The backup is the key of the certificate.
    Needed,
    /// The certificate is cut off.
    CutOff,
}

/// Where the backup of the private key at `key` is kept: next to it, under a
/// short name that is different for every key file in the directory.
pub(super) fn path_for(key: &Path) -> PathBuf {
    let digest = Sha256::digest(key.file_name().unwrap_or_default().as_encoded_bytes());
    let mut name = ".acme-old.".to_owned();
    for byte in digest.iter().take(8) {
        write!(name, "{byte:02x}").unwrap_or_default();
    }
    key.with_file_name(name)
}

/// Whether there is a backup of the private key at `key`.
pub(super) fn exists(key: &Path) -> bool {
    fs::symlink_metadata(path_for(key)).is_ok()
}

/// Lock the old private key `file`, so that a second run does not take the
/// backup of a running one for a leftover. The lock ends when the returned
/// file is closed, also if the process is killed.
///
/// Returns `None` if the file cannot be locked: not every filesystem supports
/// it, and on Windows a lock would keep other programs from reading the key.
///
/// # Errors
///
/// Fails if another run holds the lock.
fn lock(file: &Path) -> Result<Option<fs::File>> {
    let is_file = fs::symlink_metadata(file).is_ok_and(|meta| meta.is_file());
    if cfg!(windows) || !is_file {
        return Ok(None);
    }
    let Ok(handle) = fs::File::open(file) else {
        return Ok(None);
    };
    match handle.try_lock() {
        Ok(()) => Ok(Some(handle)),
        Err(TryLockError::Error(_)) => Ok(None),
        Err(TryLockError::WouldBlock) => bail!(
            "another run is saving a certificate and its key right now, and it uses {}; try \
             again when it is finished",
            file.display()
        ),
    }
}

/// The old key while a run saves the new files.
#[derive(Debug)]
pub(super) struct OldKey {
    /// Whether this run made the backup.
    is_backed_up: bool,
    /// Keeps other runs away from the backup.
    _lock: Option<fs::File>,
}

impl OldKey {
    /// Whether this run made the backup.
    pub(super) const fn is_backed_up(&self) -> bool {
        self.is_backed_up
    }
}

/// Keep the private key at `key` under its backup name. Makes no backup if
/// there is no key, or if there is a backup already: that one is from a run
/// that was cut off, see [`LastRun::CutOff`].
///
/// # Errors
///
/// Fails if the key can neither be linked nor renamed, or if another run is
/// saving its files.
pub(super) fn create(key: &Path) -> Result<OldKey> {
    let backup = path_for(key);
    let has_backup = exists(key);
    // The lock belongs to the file, so it stays when the name changes.
    let lock = lock(if has_backup { &backup } else { key })?;
    if has_backup || fs::symlink_metadata(key).is_err() {
        return Ok(OldKey {
            is_backed_up: false,
            _lock: lock,
        });
    }
    // A second name for the same file has the same owner and mode, and there
    // is a key at every moment. Not every filesystem allows it.
    if fs::hard_link(key, &backup).is_err() {
        fs::rename(key, &backup).with_context(|| {
            format!(
                "failed to keep a backup of {} as {}",
                key.display(),
                backup.display()
            )
        })?;
    }
    Ok(OldKey {
        is_backed_up: true,
        _lock: lock,
    })
}

/// Put the backup back at `key`.
///
/// # Errors
///
/// Fails if the backup cannot be renamed.
pub(super) fn restore(key: &Path) -> Result<()> {
    let backup = path_for(key);
    fs::rename(&backup, key).with_context(|| {
        format!(
            "failed to move the backup {} to {}",
            backup.display(),
            key.display()
        )
    })?;
    // Renaming does nothing if both are still names of the same file.
    delete(key)
}

/// Delete the backup of the private key at `key`, if there is one.
///
/// # Errors
///
/// Fails if the backup exists and cannot be deleted.
pub(super) fn delete(key: &Path) -> Result<()> {
    let backup = path_for(key);
    match fs::remove_file(&backup) {
        Err(error) if error.kind() != ErrorKind::NotFound => Err(error)
            .with_context(|| format!("failed to delete the old private key {}", backup.display())),
        Ok(()) | Err(_) => Ok(()),
    }
}

/// Finish or undo what an interrupted run left. Call this only if there is a
/// backup, and before anything else looks at the key.
///
/// With `force`, a backup that cannot be explained gets another name instead
/// of stopping the run. It may be the only copy of a key, so it is not deleted.
///
/// # Errors
///
/// Fails if another run is saving its files right now, if `force` is not set
/// and it is not clear what the backup is for, or if the backup cannot be
/// deleted or renamed.
///
/// # Panics
///
/// Panics if the OS random number generator fails while making the other name.
pub(super) fn settle(
    key: &Path,
    cert: &Path,
    password: Option<&str>,
    force: bool,
) -> Result<LastRun> {
    let backup = path_for(key);
    let _lock = lock(&backup)?;
    match explain(&backup, key, cert, password) {
        Ok(Backup::CutOff) => {
            tracing::warn!(
                "The last run was interrupted while it wrote {}, so the certificate is renewed now",
                cert.display()
            );
            Ok(LastRun::CutOff)
        }
        Ok(Backup::Stale) => {
            tracing::info!("Deleting the old private key {}", backup.display());
            delete(key).map(|()| LastRun::Settled)
        }
        Ok(Backup::Needed) => {
            tracing::warn!(
                "The last run was interrupted: restoring the private key {} from {}",
                key.display(),
                backup.display()
            );
            restore(key).map(|()| LastRun::Settled)
        }
        Err(reason) if force => {
            let mut other_name = backup.clone().into_os_string();
            other_name.push(format!(".{}", fs_secure::random_suffix()));
            let kept = PathBuf::from(other_name);
            fs::rename(&backup, &kept)
                .with_context(|| format!("failed to rename {}", backup.display()))?;
            tracing::warn!(
                "It is not clear what the private key backup of an interrupted run is for: \
                 {reason:#}. It is now {}. Delete it if you do not need it.",
                kept.display()
            );
            Ok(LastRun::Settled)
        }
        Err(reason) => bail!(
            "an interrupted run left {} as a backup of the private key {}, and it is not clear \
             which of the two to keep: {reason:#}. Nothing was changed. Move or delete the \
             backup if you do not need it, or pass --force to replace the key and keep the \
             backup under another name",
            backup.display(),
            key.display()
        ),
    }
}

/// Find out what the backup is for.
///
/// # Errors
///
/// Fails, with the reason, if that is not clear.
fn explain(backup: &Path, key: &Path, cert: &Path, password: Option<&str>) -> Result<Backup> {
    ensure!(
        fs::symlink_metadata(backup)?.is_file(),
        "the backup is not a regular file"
    );
    let content = fs::read(cert).with_context(|| format!("failed to read {}", cert.display()))?;
    if public_key::is_cut_off(&content) {
        return Ok(Backup::CutOff);
    }
    let cert_key = str::from_utf8(&content)
        .map_err(anyhow::Error::from)
        .and_then(public_key::of_certificate)
        .with_context(|| format!("{} is not a certificate", cert.display()))?;
    let key_fits = is_key_for(&cert_key, key, password);
    if matches!(key_fits, Ok(true)) {
        return Ok(Backup::Stale);
    }
    if is_key_for(&cert_key, backup, password)? {
        return Ok(Backup::Needed);
    }
    let _: bool = key_fits?;
    bail!("neither belongs to the certificate {}", cert.display())
}

/// Whether the file `key` holds the private key for `cert_key`.
///
/// # Errors
///
/// Fails if the file cannot be read, or its key cannot be decrypted or parsed.
pub(super) fn is_key_for(cert_key: &PublicKey, key: &Path, password: Option<&str>) -> Result<bool> {
    let pem = zeroize::Zeroizing::new(
        fs::read_to_string(key).with_context(|| format!("failed to read {}", key.display()))?,
    );
    let private_key = public_key::of_private_key(&pem, password)
        .with_context(|| format!("cannot use the key {}", key.display()))?;
    Ok(*cert_key == private_key)
}
