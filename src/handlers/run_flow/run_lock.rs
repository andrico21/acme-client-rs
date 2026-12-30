//! A lock that keeps other runs away from the files that a run will replace.
//!
//! A run holds it from before it orders a certificate until both files are
//! saved. It is on a file of its own: other programs may lock the key file, for
//! example `flock key.pem acme-client-rs run`, and that must not stop a run.
//!
//! Several certificates can share one key file with `--reuse-key`. Their runs
//! only read the key, so they share its lock, and each one locks its own
//! certificate file.
//!
//! The lock file is never deleted. A run could otherwise lock a file that
//! another run has just deleted, while a third one locks a new file.

#[cfg(unix)]
use std::fs;
use std::fs::{File, TryLockError};
use std::io;
use std::path::Path;

use anyhow::{Context as _, Result};
use tokio::task;

use super::key_backup;

/// Keeps other runs away until it is dropped. If the process is killed, the
/// kernel releases the lock.
#[derive(Debug)]
pub(crate) struct RunLock {
    /// The locked files. Those where locks do not work are missing.
    files: Vec<File>,
}

impl RunLock {
    /// Also lock `path`, and return whether that worked or locks do not work
    /// there. If it returns `false`, another run holds the lock.
    fn add(
        &mut self,
        path: &Path,
        try_lock: impl FnOnce(&File) -> Result<(), TryLockError>,
    ) -> bool {
        let lock_path = key_backup::hidden_path(path, "lock");
        let file = match open(&lock_path) {
            Ok(file) => file,
            Err(error) => {
                tracing::debug!("No lock, cannot open {}: {error}", lock_path.display());
                return true;
            }
        };
        match try_lock(&file) {
            Ok(()) => self.files.push(file),
            Err(TryLockError::WouldBlock) => return false,
            Err(TryLockError::Error(error)) => {
                tracing::debug!("No lock, cannot lock {}: {error}", lock_path.display());
            }
        }
        true
    }
}

impl Drop for RunLock {
    fn drop(&mut self) {
        // Closing the file is not enough: a child process that is just being
        // started can still have it open.
        for file in &self.files {
            if let Err(error) = file.unlock() {
                tracing::debug!("Could not release the lock: {error}");
            }
        }
    }
}

/// Take the lock for the private key at `key`, without waiting.
///
/// Never stops a run because locks do not work, for example on a filesystem
/// that does not support them. The run goes on without protection then.
///
/// # Errors
///
/// Fails if another run holds the lock, or if the blocking task panics.
// cancel-safe: at worst leaves an empty lock file or a new directory.
pub(crate) async fn acquire(key: &Path) -> Result<RunLock> {
    try_acquire(key).await?.with_context(|| busy(key))
}

/// The error message for a lock that another run holds.
pub(super) fn busy(key: &Path) -> String {
    format!(
        "another run is already replacing {} or its certificate, so this one stopped before the \
         CA issued anything; try again when the other one is finished",
        key.display()
    )
}

/// [`acquire`] that returns `None` if another run holds the lock.
///
/// # Errors
///
/// Fails if the blocking task panics.
// cancel-safe: see `acquire`.
pub(super) async fn try_acquire(key: &Path) -> Result<Option<RunLock>> {
    let owned = key.to_path_buf();
    task::spawn_blocking(move || lock_with(&owned, File::try_lock))
        .await
        .context("lock task panicked")
}

/// [`try_acquire`] for a run that replaces the certificate at `cert`, but not
/// the private key at `key`. Other runs can do the same with this key.
///
/// # Errors
///
/// Fails if the blocking task panics.
// cancel-safe: see `acquire`.
pub(super) async fn try_acquire_shared(key: &Path, cert: &Path) -> Result<Option<RunLock>> {
    let (shared, own) = (key.to_path_buf(), cert.to_path_buf());
    task::spawn_blocking(move || {
        let mut lock = lock_with(&shared, File::try_lock_shared)?;
        lock.add(&own, File::try_lock).then_some(lock)
    })
    .await
    .context("lock task panicked")
}

/// [`try_acquire`] with a replaceable lock function, so that tests can let it
/// fail. The directory of `key` is created if it is missing.
fn lock_with(
    key: &Path,
    try_lock: impl FnOnce(&File) -> Result<(), TryLockError>,
) -> Option<RunLock> {
    let mut lock = RunLock { files: Vec::new() };
    lock.add(key, try_lock).then_some(lock)
}

/// Open the lock file, and create it and its directory if they are missing.
///
/// # Errors
///
/// Fails if it cannot be opened, or if it is a symlink.
#[cfg(unix)]
fn open(path: &Path) -> io::Result<File> {
    use std::os::unix::fs::OpenOptionsExt as _;

    if let Some(folder) = path.parent() {
        fs::create_dir_all(folder)?;
    }
    // Without `O_NONBLOCK`, opening a pipe with this name would hang. On NFS, a
    // shared lock needs a readable file, and the other one a writable file.
    fs::OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)
}

/// There are no locks on other systems, because they are not tested there.
///
/// # Errors
///
/// Always fails.
#[cfg(not(unix))]
fn open(_path: &Path) -> io::Result<File> {
    Err(io::ErrorKind::Unsupported.into())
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

    /// Whether the lock was taken. `Some(false)`: locks do not work, and `None`:
    /// another run holds it.
    fn try_protect(key: &Path) -> Option<bool> {
        lock_with(key, File::try_lock).as_ref().map(protects)
    }

    const fn protects(lock: &RunLock) -> bool {
        !lock.files.is_empty()
    }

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
            let lock = lock_with(&key, unsupported);
            assert_eq!(lock.as_ref().map(protects), Some(false), "errno {errno}");
        }
        Ok(())
    }

    #[test]
    fn lock_file_that_cannot_be_opened_does_not_stop_a_run() -> Result<()> {
        let folder = tempfile::tempdir()?;
        let key = folder.path().join("key.pem");
        let path = key_backup::hidden_path(&key, "lock");
        fs::create_dir_all(&path)?;
        assert_eq!(try_protect(&key), Some(false), "a directory");
        fs::remove_dir(&path)?;
        symlink("elsewhere", &path)?;
        assert_eq!(try_protect(&key), Some(false), "a symlink");
        assert!(!folder.path().join("elsewhere").exists());
        fs::write(folder.path().join("file"), "")?;
        let not_in_a_folder = folder.path().join("file/key.pem");
        assert_eq!(try_protect(&not_in_a_folder), Some(false));
        Ok(())
    }

    #[tokio::test]
    async fn only_a_held_lock_stops_a_run() -> Result<()> {
        let folder = tempfile::tempdir()?;
        // The first issuance creates the folder.
        let key = folder.path().join("new/key.pem");
        let path = key_backup::hidden_path(&key, "lock");
        let held = acquire(&key).await?;
        assert!(protects(&held), "locks work here");
        assert_eq!(fs::metadata(&path)?.permissions().mode() & 0o777, 0o600);
        let Err(error) = acquire(&key).await else {
            anyhow::bail!("the lock is held");
        };
        assert!(error.to_string().contains("another run"), "{error}");
        let other_key = folder.path().join("new/other.pem");
        let other = acquire(&other_key).await?;
        assert!(protects(&other), "another certificate in the same folder");
        drop(held);
        assert!(path.exists(), "the file is never deleted");
        let again = acquire(&key).await?;
        assert!(protects(&again), "the lock is free again");
        Ok(())
    }

    #[tokio::test]
    async fn runs_that_reuse_a_key_only_lock_their_certificate() -> Result<()> {
        let folder = tempfile::tempdir()?;
        let key = folder.path().join("key.pem");
        let (one, two) = (folder.path().join("1.pem"), folder.path().join("2.pem"));
        let first = try_acquire_shared(&key, &one).await?;
        assert_eq!(first.as_ref().map(|lock| lock.files.len()), Some(2));
        assert!(try_acquire_shared(&key, &one).await?.is_none(), "same file");
        let second = try_acquire_shared(&key, &two).await?;
        assert!(second.is_some(), "another certificate");
        drop(first);
        assert_eq!(try_protect(&key), None, "the second run uses the key");
        drop(second);
        let replacing = acquire(&key).await?;
        assert!(try_acquire_shared(&key, &two).await?.is_none(), "replaced");
        drop(replacing);
        Ok(())
    }

    /// The other run finishes between opening and locking the file here.
    #[test]
    fn run_that_finishes_at_the_same_moment_leaves_the_lock_to_this_one() -> Result<()> {
        let folder = tempfile::tempdir()?;
        let key = folder.path().join("key.pem");
        let other = lock_with(&key, File::try_lock);
        let lock = lock_with(&key, |file| {
            drop(other);
            file.try_lock()
        });
        assert_eq!(lock.as_ref().map(protects), Some(true), "the lock is free");
        assert_eq!(try_protect(&key), None, "a third run must stop");
        Ok(())
    }
}
