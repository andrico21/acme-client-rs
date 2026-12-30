//! A lock that keeps a second run away while one repairs or saves its files.
//!
//! It is on a file of its own. Other programs may lock the key file, for
//! example `flock key.pem acme-client-rs run`, and that must not stop a run.

use std::fs::{self, File, TryLockError};
use std::io;
use std::path::{Path, PathBuf};

use anyhow::{Result, bail};

use super::key_backup;
use crate::fs_secure;

/// Holds the lock until it is dropped. If the process is killed, the kernel
/// releases the lock, and the file that is left does not block anyone.
#[derive(Debug)]
pub(super) struct RunLock {
    /// The lock file.
    path: PathBuf,
    /// Keeps the lock. Closed after [`Drop::drop`] deleted the file.
    _file: File,
}

impl Drop for RunLock {
    fn drop(&mut self) {
        fs_secure::remove_temp_file(&self.path);
    }
}

/// Take the lock for the private key at `key`.
///
/// Returns `None` if that is not possible, for example because the filesystem
/// does not support locks. The run must continue then: the lock only protects
/// against a second run at the same moment.
///
/// # Errors
///
/// Fails only if another run holds the lock.
pub(super) fn acquire(key: &Path) -> Result<Option<RunLock>> {
    acquire_with(key, File::try_lock)
}

/// [`acquire`] with a replaceable lock function, so that tests can let it fail.
///
/// # Errors
///
/// Fails only if `try_lock` returns [`TryLockError::WouldBlock`].
fn acquire_with(
    key: &Path,
    try_lock: impl FnOnce(&File) -> Result<(), TryLockError>,
) -> Result<Option<RunLock>> {
    let path = key_backup::hidden_path(key, "lock");
    let file = match open(&path) {
        Ok(file) => file,
        Err(error) => {
            tracing::debug!("No lock, cannot open {}: {error}", path.display());
            return Ok(None);
        }
    };
    match try_lock(&file) {
        Ok(()) if is_at(&file, &path) => Ok(Some(RunLock { path, _file: file })),
        // The run that held the lock finished just now and deleted the file.
        Ok(()) => Ok(None),
        Err(TryLockError::WouldBlock) => bail!(
            "another run is saving {} and its certificate right now; try again when it is finished",
            key.display()
        ),
        Err(TryLockError::Error(error)) => {
            tracing::debug!("No lock, cannot lock {}: {error}", path.display());
            fs_secure::remove_temp_file(&path);
            Ok(None)
        }
    }
}

/// Open the lock file, and create it if it is missing.
///
/// # Errors
///
/// Fails if it cannot be opened for writing, or if it is a symlink.
#[cfg(unix)]
fn open(path: &Path) -> io::Result<File> {
    use std::os::unix::fs::OpenOptionsExt as _;

    // Without `O_NONBLOCK`, opening a pipe with this name would hang.
    fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(false)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)
}

/// There are no locks on other systems: the standard library cannot tell there
/// whether two files are the same, see [`is_at`].
///
/// # Errors
///
/// Always fails.
#[cfg(not(unix))]
fn open(_path: &Path) -> io::Result<File> {
    Err(io::ErrorKind::Unsupported.into())
}

/// Whether `file` is still the file at `path`.
#[cfg(unix)]
fn is_at(file: &File, path: &Path) -> bool {
    use std::os::unix::fs::MetadataExt as _;

    match (file.metadata(), fs::symlink_metadata(path)) {
        (Ok(opened), Ok(current)) => (opened.dev(), opened.ino()) == (current.dev(), current.ino()),
        _ => false,
    }
}

/// Never called: [`open`] always fails.
#[cfg(not(unix))]
fn is_at(_file: &File, path: &Path) -> bool {
    fs::symlink_metadata(path).is_ok()
}

#[cfg(test)]
#[cfg(unix)]
mod tests {
    #![expect(
        clippy::missing_errors_doc,
        clippy::missing_panics_doc,
        clippy::panic_in_result_fn,
        reason = "a test fails by panicking and has no published docs"
    )]
    use std::os::unix::fs::{PermissionsExt as _, symlink};

    use super::*;

    #[test]
    fn missing_lock_support_does_not_stop_a_run() -> Result<()> {
        let folder = tempfile::tempdir()?;
        let key = folder.path().join("key.pem");
        for errno in [
            libc::ENOLCK,
            libc::EOPNOTSUPP,
            libc::ENOSYS,
            libc::EINVAL,
            libc::EBADF,
            libc::EIO,
        ] {
            let unsupported =
                |_: &File| Err(TryLockError::Error(io::Error::from_raw_os_error(errno)));
            assert!(acquire_with(&key, unsupported)?.is_none(), "errno {errno}");
            assert_eq!(fs::read_dir(folder.path())?.count(), 0, "errno {errno}");
        }
        Ok(())
    }

    #[test]
    fn lock_file_that_cannot_be_opened_does_not_stop_a_run() -> Result<()> {
        let folder = tempfile::tempdir()?;
        let key = folder.path().join("key.pem");
        let path = key_backup::hidden_path(&key, "lock");
        assert!(acquire(&folder.path().join("missing/key.pem"))?.is_none());
        fs::create_dir_all(&path)?;
        assert!(acquire(&key)?.is_none(), "a directory");
        fs::remove_dir(&path)?;
        symlink("elsewhere", &path)?;
        assert!(acquire(&key)?.is_none(), "a symlink");
        assert!(!folder.path().join("elsewhere").exists());
        Ok(())
    }

    #[test]
    fn only_a_held_lock_stops_a_run() -> Result<()> {
        let folder = tempfile::tempdir()?;
        let key = folder.path().join("key.pem");
        let path = key_backup::hidden_path(&key, "lock");
        // An old lock file that nobody holds.
        fs::write(&path, "")?;
        let held = acquire(&key)?;
        assert!(held.is_some(), "the lock is free");
        let Err(error) = acquire(&key) else {
            anyhow::bail!("the lock is held");
        };
        assert!(error.to_string().contains("another run is saving"));
        assert!(
            acquire(&folder.path().join("other.pem"))?.is_some(),
            "another certificate in the same folder"
        );
        drop(held);
        assert!(!path.exists(), "the file is deleted");
        let again = acquire(&key)?;
        assert!(again.is_some(), "the lock is free again");
        assert_eq!(fs::metadata(&path)?.permissions().mode() & 0o777, 0o600);
        Ok(())
    }

    /// The other run deletes the file between opening and locking it here.
    #[test]
    fn run_that_finishes_at_the_same_moment_does_not_stop_this_one() -> Result<()> {
        let folder = tempfile::tempdir()?;
        let key = folder.path().join("key.pem");
        let path = key_backup::hidden_path(&key, "lock");
        let lock = acquire_with(&key, |file| {
            fs::remove_file(&path)
                .and_then(|()| fs::write(&path, "a third run"))
                .map_err(TryLockError::Error)?;
            file.try_lock()
        })?;
        assert!(lock.is_none(), "this lock would protect nothing");
        assert!(path.exists(), "the lock file of the third run must stay");
        Ok(())
    }
}
