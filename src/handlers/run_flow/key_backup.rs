//! The backup of the old private key while `run` replaces both output files.
//!
//! The key and the certificate cannot be replaced in one step. A run that is
//! killed in between leaves the old certificate next to the new key. With the
//! backup, the next run can tell and repair that without `--force`.

use core::fmt::Write as _;
use core::str;
use std::fs;
use std::io::{self, ErrorKind};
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

/// Where the backup of the private key at `key` is kept.
pub(super) fn path_for(key: &Path) -> PathBuf {
    hidden_path(key, "old")
}

/// The path of a hidden file next to `key`. Its name is short and different
/// for every `purpose` and every key file in the directory.
pub(super) fn hidden_path(key: &Path, purpose: &str) -> PathBuf {
    let digest = Sha256::digest(key.file_name().unwrap_or_default().as_encoded_bytes());
    let mut name = format!(".acme-{purpose}.");
    for byte in digest.iter().take(8) {
        write!(name, "{byte:02x}").unwrap_or_default();
    }
    key.with_file_name(name)
}

/// A new name for the private key at `key`, for when it is replaced although
/// there is a backup of another key.
///
/// # Panics
///
/// Panics if the OS random number generator fails.
pub(super) fn replaced_path(key: &Path) -> PathBuf {
    let mut name = hidden_path(key, "replaced").into_os_string();
    name.push(format!(".{}", fs_secure::random_suffix()));
    PathBuf::from(name)
}

/// Whether there is a backup of the private key at `key`.
pub(super) fn exists(key: &Path) -> bool {
    fs::symlink_metadata(path_for(key)).is_ok()
}

/// Keep the private key at `key`, which is going to be replaced, under its
/// backup name.
///
/// Returns `false` if it makes no backup, because there is no key, or because
/// there is a backup already: that one is from a run that was cut off, see
/// [`LastRun::CutOff`]. The key then gets the name [`replaced_path`]. It can be
/// the key of a certificate that the user can still download.
///
/// # Errors
///
/// Fails if the key cannot be kept, or if `key` cannot be statted for a reason
/// other than absence. Nothing is changed then.
///
/// # Panics
///
/// Panics if the OS random number generator fails.
pub(super) fn create(key: &Path) -> Result<bool> {
    let backup = path_for(key);
    if exists(key) {
        return keep_current(key, &backup, &replaced_path(key)).map(|()| false);
    }
    match fs::symlink_metadata(key) {
        Ok(_) => {}
        Err(error) if error.kind() == ErrorKind::NotFound => return Ok(false),
        Err(error) => {
            return Err(error).with_context(|| format!("failed to stat {}", key.display()));
        }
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
    Ok(true)
}

/// Put the backup back at `key`.
///
/// If another key is there, that one is first kept as `kept`, so restoring never
/// destroys a key. The path is not missing in between, even if the process is
/// killed.
///
/// # Errors
///
/// Fails if the current key cannot be kept or the backup cannot be renamed.
/// `key` and the backup are unchanged then. Also fails if the backup is another
/// name of `key` and cannot be deleted.
pub(super) fn restore(key: &Path, kept: &Path) -> Result<()> {
    restore_with(key, kept, |from, to| fs::rename(from, to))
}

/// [`restore`] with a replaceable rename function, so that a test can stop
/// before it.
///
/// # Errors
///
/// See [`restore`].
pub(super) fn restore_with(
    key: &Path,
    kept: &Path,
    rename: impl FnOnce(&Path, &Path) -> io::Result<()>,
) -> Result<()> {
    let backup = path_for(key);
    keep_current(key, &backup, kept)?;
    rename(&backup, key).with_context(|| {
        format!(
            "failed to move the backup {} to {}",
            backup.display(),
            key.display()
        )
    })?;
    // Renaming does nothing if both are still names of the same file.
    delete(key)
}

/// Give the private key at `key` the second name `kept`. Does nothing if there
/// is no key, or if it is the same as the backup.
///
/// # Errors
///
/// Fails if `kept` exists, or if the key can neither be linked nor copied with
/// its owner and mode. Nothing is changed then.
fn keep_current(key: &Path, backup: &Path, kept: &Path) -> Result<()> {
    let read = |path: &Path| fs::read(path).map(zeroize::Zeroizing::new);
    match (read(key), read(backup)) {
        (Err(error), _) if error.kind() == ErrorKind::NotFound => return Ok(()),
        (Ok(current), Ok(old)) if *current == *old => return Ok(()),
        _ => {}
    }
    // As in `create`: a second name keeps the owner and mode.
    if fs::hard_link(key, kept).is_err() {
        fs_secure::copy_secret_file(key, kept).with_context(|| {
            format!(
                "failed to keep the private key {} as {}, so it was not replaced",
                key.display(),
                kept.display()
            )
        })?;
    }
    tracing::warn!(
        "The private key that was at {} is kept as {}",
        key.display(),
        kept.display()
    );
    Ok(())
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

/// Finish or undo what an interrupted run left. Call this only with the lock
/// of [`super::run_lock`] and if there is a backup, and before anything else
/// looks at the key.
///
/// With `force`, a backup that cannot be explained gets another name instead
/// of stopping the run. It may be the only copy of a key, so it is not deleted.
///
/// # Errors
///
/// Fails if `force` is not set and it is not clear what the backup is for, or
/// if the backup cannot be deleted or renamed.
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
            restore(key, &replaced_path(key)).map(|()| LastRun::Settled)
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
