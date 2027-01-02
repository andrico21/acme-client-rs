//! Secure on-disk writes for secret material (account keys, private keys).
//!
//! Guarantees:
//! - Mode `0o600` on Unix (owner read/write only) — no `umask` surprises.
//! - `O_NOFOLLOW` on Unix — refuse to follow attacker-planted symlinks.
//! - Atomic: write to a temp file in the same directory, `fsync`, then
//!   `rename`. Readers never observe a half-written secret file.
//! - Refuses to overwrite an existing file unless `force = true`. This
//!   prevents accidental clobbering of an in-use account or private key.

use crate::path_guard;
use anyhow::{Context as _, Result, bail};
use std::fs;
use std::fs::OpenOptions;
#[cfg(unix)]
use std::fs::Permissions;
use std::io;
use std::io::ErrorKind;
use std::path::Path;
use std::path::PathBuf;
use tokio::fs::try_exists;
use tokio::task;

/// Whether `write_secret_file` may overwrite an existing file at `path`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Overwrite {
    /// Refuse to write if `path` already exists, including as a symlink.
    Forbid,
    /// Allow writing when `path` exists, unless it is a symlink (an existing
    /// directory still fails at the rename).
    Allow,
}

/// Write `contents` to `path` with the secret-file guarantees above.
///
/// On non-Unix platforms permissions are not enforced (Windows ACLs are
/// out of scope for this client; the atomic-rename + no-overwrite checks
/// still apply).
///
/// # Errors
///
/// Fails if [`stage_secret_file`] or [`install`] fails.
///
/// # Panics
///
/// Panics if the OS random number generator fails while generating the
/// temporary file name.
pub(crate) fn write_secret_file(path: &Path, contents: &[u8], overwrite: Overwrite) -> Result<()> {
    let tmp_path = stage_secret_file(path, contents, overwrite)?;
    install(&tmp_path, path).inspect_err(|_| remove_temp_file(&tmp_path))
}

/// Do everything that [`write_secret_file`] does before it replaces `path`.
/// Returns the temporary file, which is complete and flushed to disk.
///
/// # Errors
///
/// Fails if `path_guard::check_blocking` refuses `path` (on Linux, an invalid
/// path, too many symlinks, a system filesystem or system location, or an SSH
/// directory); if [`Overwrite::Forbid`] is used and `path` already exists,
/// including as a symlink, or cannot be statted for a reason other than
/// absence; if [`Overwrite::Allow`] is used and `path` is a symlink; or if
/// [`write_temp_file_for`] fails.
///
/// # Panics
///
/// Panics if the OS random number generator fails while generating the
/// temporary file name.
pub(crate) fn stage_secret_file(
    path: &Path,
    contents: &[u8],
    overwrite: Overwrite,
) -> Result<PathBuf> {
    path_guard::check_blocking(path)?;
    if overwrite == Overwrite::Forbid {
        refuse_existing(path)?;
    } else if let Ok(meta) = fs::symlink_metadata(path)
        && meta.file_type().is_symlink()
    {
        bail!(
            "refusing to overwrite symlink {} (remove it manually)",
            path.display()
        );
    } else {
        // Nothing is there, or it may be replaced.
    }
    write_temp_file_for(path, contents)
}

/// Fail if there is anything at `path`, including a symlink.
///
/// # Errors
///
/// Fails if `path` exists, or cannot be statted for a reason other than
/// absence.
pub(crate) fn refuse_existing(path: &Path) -> Result<()> {
    match fs::symlink_metadata(path) {
        Ok(_) => bail!(
            "refusing to overwrite existing file {} (pass --force to override)",
            path.display()
        ),
        Err(error) if error.kind() == ErrorKind::NotFound => Ok(()),
        Err(error) => Err(error).with_context(|| format!("failed to stat {}", path.display())),
    }
}

/// Whether writing failed because it is not allowed, and not because of a full
/// disk or another problem.
pub(crate) fn is_denied(error: &anyhow::Error) -> bool {
    error
        .root_cause()
        .downcast_ref::<io::Error>()
        .is_some_and(|cause| {
            matches!(
                cause.kind(),
                ErrorKind::PermissionDenied | ErrorKind::ReadOnlyFilesystem
            )
        })
}

/// Rename the temporary file `tmp_path` to `path` and flush the directory.
///
/// # Errors
///
/// Fails if the rename fails; nothing is changed then. Also fails if
/// [`fsync_dir`] cannot open or sync the directory of `path`; it holds the new
/// file then.
pub(crate) fn install(tmp_path: &Path, path: &Path) -> Result<()> {
    fs::rename(tmp_path, path)
        .with_context(|| format!("failed to atomically rename into {}", path.display()))?;
    let parent = ensure_parent_dir(path)?;
    fsync_dir(parent).with_context(|| format!("failed to fsync directory {}", parent.display()))
}

/// Open `path` for reading. Refuses a symlink as the last component, and does
/// not block on a FIFO.
///
/// # Errors
///
/// Fails if `path` cannot be opened or is a symlink.
#[cfg(unix)]
fn open_nofollow_read(path: &Path) -> io::Result<fs::File> {
    use std::os::unix::fs::OpenOptionsExt as _;
    OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)
}

/// Copy the secret file `from` to the new file `to`, with the same owner and
/// mode, and flush it to disk.
///
/// On Unix the source is read and the copy's owner and mode are set through
/// open handles, so a path swapped during the copy is not followed.
///
/// # Errors
///
/// Fails if `from` is not a regular file or cannot be read, if `to` exists, or
/// if it cannot be written or given the owner and mode of `from`. There is no
/// incomplete copy then.
pub(crate) fn copy_secret_file(from: &Path, to: &Path) -> Result<()> {
    let meta = fs::symlink_metadata(from)?;
    if !meta.is_file() {
        bail!("{} is not a regular file", from.display());
    }
    let (handle_meta, content) = read_secret(from, meta)?;
    let result =
        write_temp_file(to, &content).and_then(|file| copy_owner_and_mode(&handle_meta, &file));
    if let Err(error) = &result
        && error.kind() != ErrorKind::AlreadyExists
    {
        remove_temp_file(to);
    }
    result.with_context(|| format!("failed to copy {} to {}", from.display(), to.display()))
}

/// Read the regular file `path`, whose metadata by path is `meta`. On Unix
/// the file is opened once and the metadata and bytes come from that handle,
/// so a path swapped after the check is not followed.
///
/// # Errors
///
/// Fails if the file cannot be opened or read, or is no longer a regular file.
#[cfg(unix)]
fn read_secret(
    path: &Path,
    _meta: fs::Metadata,
) -> Result<(fs::Metadata, zeroize::Zeroizing<Vec<u8>>)> {
    let mut file = open_nofollow_read(path)?;
    let meta = file.metadata()?;
    if !meta.is_file() {
        bail!("{} is not a regular file", path.display());
    }
    let mut content = zeroize::Zeroizing::new(Vec::new());
    let _: u64 = io::copy(&mut file, &mut *content)?;
    Ok((meta, content))
}

/// Read the file `path`, whose metadata is `meta`.
///
/// # Errors
///
/// Fails if the file cannot be read.
#[cfg(not(unix))]
fn read_secret(
    path: &Path,
    meta: fs::Metadata,
) -> Result<(fs::Metadata, zeroize::Zeroizing<Vec<u8>>)> {
    Ok((meta, zeroize::Zeroizing::new(fs::read(path)?)))
}

/// Give the open file the owner and mode in `meta`. Changes only what is
/// different, because some filesystems refuse any change.
///
/// # Errors
///
/// Fails if one of them cannot be changed.
#[cfg(unix)]
fn copy_owner_and_mode(meta: &fs::Metadata, file: &fs::File) -> io::Result<()> {
    use std::os::unix::fs::{MetadataExt as _, fchown};
    let current = file.metadata()?;
    if (current.uid(), current.gid()) != (meta.uid(), meta.gid()) {
        fchown(file, Some(meta.uid()), Some(meta.gid()))?;
    }
    if current.mode() != meta.mode() {
        file.set_permissions(meta.permissions())?;
    }
    sync(file)
}

/// Does nothing: other systems have no Unix owner and mode.
///
/// # Errors
///
/// Never fails.
#[cfg(not(unix))]
#[expect(
    clippy::unnecessary_wraps,
    reason = "the same signature as the Unix version"
)]
const fn copy_owner_and_mode(_meta: &fs::Metadata, _file: &fs::File) -> io::Result<()> {
    Ok(())
}

/// Delete a temporary file, unless it is already gone. Only warns if that
/// fails.
pub(crate) fn remove_temp_file(tmp_path: &Path) {
    if let Err(error) = fs::remove_file(tmp_path)
        && error.kind() != ErrorKind::NotFound
    {
        tracing::warn!("failed to remove temp file {}: {error}", tmp_path.display());
    }
}

/// Write `contents` to a new temporary file in the directory of `path`, which
/// is created if it is missing. Returns the temporary file.
///
/// # Errors
///
/// Fails if [`ensure_parent_dir`] cannot create the parent directory or `path`
/// has no file name, or if [`write_unique_temp_file`] cannot create, write, or
/// sync a temporary file.
///
/// # Panics
///
/// Panics if the OS random number generator fails while generating the
/// temporary file name.
pub(crate) fn write_temp_file_for(path: &Path, contents: &[u8]) -> Result<PathBuf> {
    // Create the temp file under an unpredictable, randomly-suffixed name with
    // `O_EXCL` (`create_new`) and never `remove_file` an existing temp first:
    // a deterministic name plus pre-removal lets an attacker in a shared parent
    // dir pre-plant or race the temp path (symlink attack / DoS). We retry on
    // the rare `AlreadyExists` collision rather than clobbering.
    write_unique_temp_file(ensure_parent_dir(path)?, contents)
}

/// Create the parent directory of `path` if it is missing, and return it.
///
/// A missing or empty parent is treated as `.`; paths with no file name
/// (such as `/`, `.` or `..`) fail instead of returning one.
///
/// # Errors
///
/// Fails if creating the missing parent directories with `create_dir_all`
/// fails, or if `path` has no file name (for example `/`).
fn ensure_parent_dir(path: &Path) -> Result<&Path> {
    let parent = path
        .parent()
        .filter(|parent_path| !parent_path.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    if !parent.exists() {
        fs::create_dir_all(parent)
            .with_context(|| format!("failed to create parent directory {}", parent.display()))?;
    }
    if path.file_name().is_none() {
        bail!("invalid output path {}", path.display());
    }
    Ok(parent)
}

/// How much [`check_can_create`] writes: more than a certificate chain or a key
/// needs.
const CHECK_SIZE: usize = 0x0001_0000;

/// Check that a file can be created next to `path` and that there is room for
/// it, by writing and removing a temporary one. Creates a missing parent
/// directory. Does not check the file name of `path` itself.
///
/// # Errors
///
/// Fails if [`write_temp_file_for`] fails, for example because the disk or the
/// quota is full, or if removing the temporary file fails.
///
/// # Panics
///
/// Panics if the OS random number generator fails while generating the
/// temporary file name.
fn check_can_create(path: &Path) -> Result<()> {
    use rand_core::Rng as _;
    // Some filesystems compress, and would need no room for zeros.
    let mut content = vec![0_u8; CHECK_SIZE];
    rand_core::UnwrapErr(getrandom::SysRng).fill_bytes(&mut content);
    let tmp_path = write_temp_file_for(path, &content)?;
    fs::remove_file(&tmp_path)
        .with_context(|| format!("failed to remove temp file {}", tmp_path.display()))
}

/// Check that [`write_secret_file`] with [`Overwrite::Allow`] could write
/// `path`, without changing it.
///
/// The target file is left untouched, but a missing parent directory is
/// created and a temporary file is created and removed.
///
/// # Errors
///
/// Fails if `path_guard::check_blocking` refuses `path`; if `path` exists and
/// is a symlink, a directory or a mount point; if `path` cannot be statted for
/// a reason other than absence, such as a name that is too long; or if
/// [`check_can_create`] fails (for example, the parent directory cannot be
/// created, `path` has no file name, or the temporary file cannot be created,
/// written, or removed).
///
/// # Panics
///
/// Panics if the OS random number generator fails while generating the
/// temporary file name.
pub(crate) fn check_secret_target(path: &Path) -> Result<()> {
    path_guard::check_blocking(path)?;
    match fs::symlink_metadata(path) {
        Ok(meta) if meta.file_type().is_symlink() => bail!(
            "refusing to overwrite symlink {} (remove it manually)",
            path.display()
        ),
        Ok(meta) if meta.is_dir() => bail!("{} is a directory", path.display()),
        #[cfg(target_os = "linux")]
        Ok(_) if is_mount_point(path) => bail!(
            "{} is a mount point, so it cannot be replaced; mount its directory instead",
            path.display()
        ),
        Err(error) if error.kind() != ErrorKind::NotFound => {
            Err(error).with_context(|| format!("failed to stat {}", path.display()))
        }
        Ok(_) | Err(_) => check_can_create(path),
    }
}

/// Whether a filesystem or a single file is mounted at `path`, as with
/// `docker run -v ./key.pem:/data/key.pem`. A rename cannot replace it.
#[cfg(target_os = "linux")]
fn is_mount_point(path: &Path) -> bool {
    let (Ok(real), Ok(table)) = (
        fs::canonicalize(path),
        fs::read_to_string("/proc/self/mountinfo"),
    ) else {
        return false;
    };
    is_in_mount_table(&table, &real)
}

/// Whether `table`, in the format of `/proc/self/mountinfo`, has a mount at
/// `real`.
#[cfg(target_os = "linux")]
fn is_in_mount_table(table: &str, real: &Path) -> bool {
    let Some(name) = real.to_str() else {
        return false;
    };
    // The kernel escapes these characters. The backslash must go first.
    let escaped = [
        ('\\', "\\134"),
        (' ', "\\040"),
        ('\t', "\\011"),
        ('\n', "\\012"),
    ]
    .into_iter()
    .fold(name.to_owned(), |text, (from, to)| text.replace(from, to));
    table
        .lines()
        .any(|line| line.split(' ').nth(4) == Some(escaped.as_str()))
}

/// Check that `fs::write` could write `path`, without changing it.
///
/// The target file itself is not changed; a missing parent directory is
/// created and a temporary file is created and removed. If `path` is a link,
/// this happens in the folder of the file it leads to. If only an existing file
/// itself is writable and not its folder, the free space is not checked. An
/// existing device or pipe is accepted without being opened.
///
/// # Errors
///
/// Fails if `path_guard::check_blocking` refuses `path`; if `path` is a
/// directory; if `path` is an existing regular file that cannot be opened for
/// writing; if `path` cannot be statted for a reason other than absence, such
/// as a name that is too long; or if [`check_can_create`] fails.
///
/// # Panics
///
/// Panics if the OS random number generator fails while generating the
/// temporary file name.
pub(crate) fn check_plain_target(path: &Path) -> Result<()> {
    path_guard::check_blocking(path)?;
    match fs::metadata(path) {
        Ok(meta) if meta.is_dir() => bail!("{} is a directory", path.display()),
        Ok(meta) if meta.is_file() => {
            OpenOptions::new()
                .write(true)
                .open(path)
                .map(drop)
                .with_context(|| format!("{} is not writable", path.display()))?;
            match check_can_create(&path_guard::real_path(path)?) {
                Err(error) if is_denied(&error) => Ok(()),
                result => result,
            }
        }
        // A device or a pipe: opening it could block or have side effects.
        Ok(_) => Ok(()),
        Err(error) if error.kind() == ErrorKind::NotFound => {
            check_can_create(&path_guard::real_path(path)?)
        }
        Err(error) => Err(error).with_context(|| format!("failed to stat {}", path.display())),
    }
}

/// Number of attempts to create a unique temporary file before giving up.
const TEMP_NAME_RETRIES: u32 = 8;

/// Write `contents` to a freshly created, randomly named temp file in `parent`
/// and return its path. The name is short, because the name of the real file
/// may already be as long as the filesystem allows.
///
/// Each attempt uses `O_EXCL`/`create_new`; an
/// `AlreadyExists` collision (random-name clash or attacker-planted path) is
/// retried with a fresh suffix up to [`TEMP_NAME_RETRIES`] times.
///
/// # Errors
///
/// Fails if [`write_temp_file`] fails for any error other than
/// `AlreadyExists`, or if all [`TEMP_NAME_RETRIES`] attempts collide with an
/// existing path.
///
/// # Panics
///
/// Panics if the OS random number generator fails while generating a suffix.
fn write_unique_temp_file(parent: &Path, contents: &[u8]) -> Result<PathBuf> {
    let mut last_err: Option<io::Error> = None;
    for _ in 0..TEMP_NAME_RETRIES {
        let tmp_path = parent.join(format!(".acme-tmp.{}", random_suffix()));
        match write_temp_file(&tmp_path, contents).map(drop) {
            Ok(()) => return Ok(tmp_path),
            Err(error) if error.kind() == ErrorKind::AlreadyExists => {
                last_err = Some(error);
            }
            Err(error) => {
                // It can hold a part of a private key.
                remove_temp_file(&tmp_path);
                return Err(error)
                    .with_context(|| format!("failed to write temp file in {}", parent.display()));
            }
        }
    }
    Err(last_err.map_or_else(
        || anyhow::anyhow!("temp file name collision"),
        anyhow::Error::from,
    ))
    .with_context(|| {
        format!(
            "failed to create unique temp file in {} after {TEMP_NAME_RETRIES} attempts",
            parent.display()
        )
    })
}

/// 16 lowercase-hex characters from 8 bytes of OS CSPRNG entropy.
///
/// # Panics
///
/// Panics if the OS random number generator fails.
pub(crate) fn random_suffix() -> String {
    use rand_core::Rng as _;
    let mut rng = rand_core::UnwrapErr(getrandom::SysRng);
    let mut bytes = [0_u8; 8];
    rng.fill_bytes(&mut bytes);
    let mut suffix = String::with_capacity(16);
    for byte in bytes {
        use core::fmt::Write as _;
        write!(suffix, "{byte:02x}").unwrap_or_default();
    }
    suffix
}

/// Flush a file or a directory to disk. Does nothing on a filesystem that does
/// not support it.
///
/// # Errors
///
/// Fails if the data could not be written, for example because the disk is
/// full.
pub(crate) fn sync(file: &fs::File) -> io::Result<()> {
    match file.sync_all() {
        Err(error)
            if matches!(
                error.kind(),
                ErrorKind::InvalidInput | ErrorKind::Unsupported
            ) =>
        {
            Ok(())
        }
        result => result,
    }
}

/// Creates a new file at `tmp_path` requesting mode `0o600`, without
/// following symlinks (`O_NOFOLLOW`), writes `contents`, and flushes it with
/// [`sync`]. Returns the open file.
///
/// # Errors
///
/// Fails if `tmp_path` already exists or is a symlink, if the file cannot be
/// created or opened, or if writing `contents` or [`sync`] fails.
#[cfg(unix)]
fn write_temp_file(tmp_path: &Path, contents: &[u8]) -> io::Result<fs::File> {
    use std::io::Write as _;
    use std::os::unix::fs::OpenOptionsExt as _;

    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW)
        .open(tmp_path)?;
    file.write_all(contents)?;
    sync(&file)?;
    Ok(file)
}

/// Write a new file and flush it to disk; other systems have no Unix file mode.
/// Returns the open file.
///
/// # Errors
///
/// Fails if `tmp_path` already exists or cannot be written.
#[cfg(not(unix))]
fn write_temp_file(tmp_path: &Path, contents: &[u8]) -> io::Result<fs::File> {
    use std::io::Write as _;
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(tmp_path)?;
    file.write_all(contents)?;
    sync(&file)?;
    Ok(file)
}

/// Warn (via `tracing::warn!`) if `path` is group- or world-readable on Unix.
///
/// Intended for sensitive inputs (config files, password files) where we
/// cannot refuse to read — the user may have intentionally relaxed perms —
/// but where lax modes likely indicate a misconfiguration. No-op on non-Unix
/// and silently ignores stat failures (the caller will surface read errors).
#[cfg_attr(
    not(unix),
    expect(
        clippy::missing_const_for_fn,
        reason = "only the Unix version does real work"
    )
)]
pub(crate) fn warn_if_world_readable(path: &Path, kind: &str) {
    #[cfg(unix)]
    {
        if let Some(mode) = permissive_mode(path) {
            tracing::warn!(
                "{} file {} has permissive mode {:o} (group/world accessible) \u{2014} consider `chmod 600 {}`",
                kind,
                path.display(),
                mode,
                path.display(),
            );
        }
    }
    #[cfg(not(unix))]
    {
        let _: (&Path, &str) = (path, kind);
    }
}

/// Async wrapper for [`warn_if_world_readable`] that keeps the blocking
/// `symlink_metadata` syscall off the runtime worker thread.
///
/// A `JoinError` is discarded: this advisory check must never fail issuance.
// cancel-safe: the only side effect is a `tracing::warn!`, and dropping the
// future at the await point merely skips the advisory.
pub(crate) async fn warn_if_world_readable_async(path: &Path, kind: &str) {
    let owned_path = path.to_path_buf();
    let owned_kind = kind.to_owned();
    let _unused =
        task::spawn_blocking(move || warn_if_world_readable(&owned_path, &owned_kind)).await;
}

/// Async `Path::exists()`, keeping the blocking `stat(2)` off a runtime worker.
/// Mirrors std semantics, including reporting I/O errors as `false`.
// cancel-safe: pure metadata probe; dropping the future has no side effect.
pub(crate) async fn path_exists(path: &Path) -> bool {
    try_exists(path).await.unwrap_or(false)
}

/// Group/world-accessible `0o777` bits of `path`, or `None`. Uses
/// `symlink_metadata` (NOT `metadata`) so a sensitive path that is itself a
/// symlink is flagged via its own `0o777` mode instead of statting the target.
#[cfg(unix)]
fn permissive_mode(path: &Path) -> Option<u32> {
    use std::os::unix::fs::MetadataExt as _;
    let meta = fs::symlink_metadata(path).ok()?;
    let mode = meta.mode() & 0o777;
    (mode & 0o077 != 0).then_some(mode)
}

/// Opens `dir` and flushes it to disk with [`sync`], making a rename in it
/// durable.
///
/// # Errors
///
/// Fails if `dir` cannot be opened or [`sync`] fails.
#[cfg(unix)]
fn fsync_dir(dir: &Path) -> io::Result<()> {
    let handle = fs::File::open(dir)?;
    sync(&handle)
}

/// Does nothing: only Unix can flush a directory.
///
/// # Errors
///
/// Never fails.
#[cfg(not(unix))]
#[expect(
    clippy::unnecessary_wraps,
    reason = "the same signature as the Unix version"
)]
const fn fsync_dir(_dir: &Path) -> io::Result<()> {
    Ok(())
}

/// Re-assert `0o600` (owner read/write only) on an existing secret file.
///
/// Used on the `--reuse-key` skip path where the on-disk key is reused
/// as-is: the file may have been created with a permissive umask before
/// this client took ownership of it, so we must enforce the secret-file
/// mode every run, not only when we write.
///
/// A symlink is left alone with a warning, so the mode of its target is never
/// changed.
///
/// On non-Unix platforms this is a documented no-op (Windows ACLs are
/// out of scope for this client, mirroring `write_secret_file`).
///
/// # Errors
///
/// On Unix, fails if `path` cannot be statted or opened, or if its mode cannot
/// be set to `0o600` (for example, the file does not exist or belongs to
/// another user). On non-Unix, never fails.
#[cfg_attr(
    not(unix),
    expect(
        clippy::missing_const_for_fn,
        clippy::unnecessary_wraps,
        reason = "only the Unix version does real work"
    )
)]
pub(crate) fn ensure_secret_perms(path: &Path) -> Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        let is_link = fs::symlink_metadata(path)
            .with_context(|| format!("failed to stat {}", path.display()))?
            .file_type()
            .is_symlink();
        if is_link {
            tracing::warn!(
                "{} is a symlink; not changing the mode of its target",
                path.display()
            );
            return Ok(());
        }
        open_nofollow_read(path)
            .and_then(|file| file.set_permissions(Permissions::from_mode(0o600)))
            .with_context(|| format!("failed to chmod 0600 on {}", path.display()))?;
    }
    #[cfg(not(unix))]
    {
        let _: &Path = path;
    }
    Ok(())
}

/// Unit tests for secret-file writing, permission checks, and target checks.
#[cfg(test)]
#[expect(clippy::panic, reason = "a test fails by panicking")]
#[expect(
    clippy::missing_errors_doc,
    clippy::missing_panics_doc,
    clippy::panic_in_result_fn,
    reason = "a test fails by panicking and has no published docs"
)]
mod tests {
    use super::*;
    use core::result;
    use std::env;
    use std::fs::File;
    use std::io::Read as _;
    use std::process;

    fn tmpdir(tag: &str) -> Result<PathBuf> {
        let path = env::temp_dir().join(format!("acme-fs-secure-{}-{tag}", process::id()));
        let _unused = fs::remove_dir_all(&path);
        fs::create_dir_all(&path)?;
        Ok(path)
    }

    /// Line 2 is what `docker run -v ./key.pem:/data/key.pem` adds.
    #[cfg(target_os = "linux")]
    #[test]
    fn mounted_files_are_found_in_the_mount_table() {
        let table = "\
25 1 8:1 / / rw,relatime shared:1 - ext4 /dev/sda1 rw
90 25 8:1 /srv/key.pem /data/key.pem rw,relatime - ext4 /dev/sda1 rw
91 25 8:1 /srv/k /data/my\\040key\\134.pem rw,relatime - ext4 /dev/sda1 rw
";
        for mounted in ["/", "/data/key.pem", "/data/my key\\.pem"] {
            assert!(is_in_mount_table(table, Path::new(mounted)), "{mounted}");
        }
        for other in ["/data", "/data/cert.pem", "/srv/key.pem", "/data/my"] {
            assert!(!is_in_mount_table(table, Path::new(other)), "{other}");
        }
    }

    #[test]
    fn writes_file_with_0600_on_unix() -> Result<()> {
        let dir = tmpdir("writes_0600")?;
        let path = dir.join("k.pem");
        write_secret_file(&path, b"hello", Overwrite::Forbid)?;
        let mut text = String::new();
        let _: usize = File::open(&path)?.read_to_string(&mut text)?;
        assert_eq!(text, "hello");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            let mode = fs::metadata(&path)?.permissions().mode() & 0o777;
            assert_eq!(mode, 0o600);
        }
        Ok(())
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn system_locations_are_refused() {
        // Not even root can create a file here if the check is missing.
        let path = Path::new("/proc/acme-test.pem");
        for result in [
            write_secret_file(path, b"x", Overwrite::Allow),
            check_secret_target(path),
            check_plain_target(path),
        ] {
            let err = result.map_or_else(|error| format!("{error:#}"), |()| "no error".to_owned());
            assert!(err.contains("refusing to write to"), "{err}");
        }
    }

    #[test]
    fn refuses_overwrite_without_force() -> Result<()> {
        let dir = tmpdir("refuses_overwrite")?;
        let path = dir.join("k.pem");
        write_secret_file(&path, b"first", Overwrite::Forbid)?;
        let Err(err) = write_secret_file(&path, b"second", Overwrite::Forbid) else {
            panic!("expected refusal to overwrite");
        };
        assert!(err.to_string().contains("refusing to overwrite"));
        Ok(())
    }

    #[test]
    fn force_overwrites_regular_file() -> Result<()> {
        let dir = tmpdir("force_overwrites")?;
        let path = dir.join("k.pem");
        write_secret_file(&path, b"first", Overwrite::Forbid)?;
        write_secret_file(&path, b"second", Overwrite::Allow)?;
        let mut text = String::new();
        let _: usize = File::open(&path)?.read_to_string(&mut text)?;
        assert_eq!(text, "second");
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn force_refuses_symlink() -> Result<()> {
        use std::os::unix::fs::symlink;
        let dir = tmpdir("force_refuses_symlink")?;
        let target = dir.join("real");
        fs::write(&target, b"x")?;
        let link = dir.join("k.pem");
        symlink(&target, &link)?;
        let Err(err) = write_secret_file(&link, b"second", Overwrite::Allow) else {
            panic!("expected refusal on symlink");
        };
        assert!(err.to_string().contains("symlink"));
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn l4_symlink_metadata_used() -> Result<()> {
        use std::os::unix::fs::PermissionsExt as _;
        use std::os::unix::fs::symlink;
        let dir = tmpdir("l4_symlink_metadata")?;
        let target = dir.join("secret");
        fs::write(&target, b"x")?;
        fs::set_permissions(&target, Permissions::from_mode(0o600))?;
        assert_eq!(permissive_mode(&target), None);

        let link = dir.join("link");
        symlink(&target, &link)?;
        assert!(
            permissive_mode(&link).is_some(),
            "symlink must be flagged via symlink_metadata (metadata would follow to the 0600 target)"
        );
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn copy_has_the_same_owner_and_mode_and_replaces_nothing() -> Result<()> {
        use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _, symlink};

        let dir = tmpdir("copy")?;
        let (from, to) = (dir.join("from"), dir.join("to"));
        for mode in [0o400, 0o600, 0o640] {
            fs::write(&from, "secret")?;
            fs::set_permissions(&from, Permissions::from_mode(mode))?;
            copy_secret_file(&from, &to)?;
            let (old, new) = (fs::metadata(&from)?, fs::metadata(&to)?);
            assert_eq!(new.mode() & 0o7777, mode);
            assert_eq!((new.uid(), new.gid()), (old.uid(), old.gid()));
            assert_eq!(fs::read_to_string(&to)?, "secret");
            fs::remove_file(&from)?;
            fs::remove_file(&to)?;
        }

        fs::write(&from, "secret")?;
        fs::write(&to, "another key")?;
        assert!(copy_secret_file(&from, &to).is_err(), "it exists");
        assert_eq!(fs::read_to_string(&to)?, "another key");
        fs::remove_file(&to)?;
        symlink(&from, dir.join("link"))?;
        assert!(copy_secret_file(&dir.join("link"), &to).is_err(), "a link");
        assert!(!to.exists(), "no copy");
        fs::remove_dir_all(&dir)?;
        Ok(())
    }

    /// A path swapped for a link after the copy is created does not move the
    /// chmod to the target of the link.
    #[cfg(unix)]
    #[test]
    fn owner_and_mode_go_to_the_open_file_not_the_path() -> Result<()> {
        use std::os::unix::fs::{PermissionsExt as _, symlink};

        let dir = tmpdir("open_file")?;
        let victim = dir.join("victim");
        fs::write(&victim, "v")?;
        fs::set_permissions(&victim, Permissions::from_mode(0o644))?;

        let copy = dir.join("copy");
        let file = write_temp_file(&copy, b"k")?;
        let moved = dir.join("moved");
        fs::rename(&copy, &moved)?;
        symlink(&victim, &copy)?;

        let source = dir.join("source");
        fs::write(&source, "s")?;
        fs::set_permissions(&source, Permissions::from_mode(0o640))?;
        let meta = fs::metadata(&source)?;
        copy_owner_and_mode(&meta, &file)?;

        assert_eq!(fs::metadata(&victim)?.permissions().mode() & 0o777, 0o644);
        assert_eq!(fs::metadata(&moved)?.permissions().mode() & 0o777, 0o640);
        fs::remove_dir_all(&dir)?;
        Ok(())
    }

    #[test]
    fn m4_random_suffix_is_unpredictable() {
        let first = random_suffix();
        let second = random_suffix();
        assert_eq!(first.len(), 16);
        assert!(first.chars().all(|symbol| symbol.is_ascii_hexdigit()));
        assert_ne!(
            first, second,
            "two suffixes must differ (random, not pid-deterministic)"
        );
    }

    #[test]
    fn m4_no_leftover_temp_files_after_write() -> Result<()> {
        let dir = tmpdir("m4_no_leftover")?;
        let path = dir.join("k.pem");
        write_secret_file(&path, b"secret", Overwrite::Forbid)?;
        let leftover: Vec<_> = fs::read_dir(&dir)?
            .filter_map(result::Result::ok)
            .map(|entry| entry.file_name().to_string_lossy().into_owned())
            .filter(|n| n.contains("acme-tmp"))
            .collect();
        assert!(
            leftover.is_empty(),
            "temp files must not survive: {leftover:?}"
        );
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn w17_ensure_secret_perms_tightens_0644_to_0600() -> Result<()> {
        use std::os::unix::fs::PermissionsExt as _;
        let dir = tmpdir("w17_ensure_perms")?;
        let path = dir.join("reused.key");
        fs::write(&path, b"PEM")?;
        fs::set_permissions(&path, Permissions::from_mode(0o644))?;
        assert_eq!(fs::metadata(&path)?.permissions().mode() & 0o777, 0o644);
        ensure_secret_perms(&path)?;
        assert_eq!(
            fs::metadata(&path)?.permissions().mode() & 0o777,
            0o600,
            "ensure_secret_perms must chmod to 0600"
        );
        Ok(())
    }

    /// A symlinked key is allowed, and the mode of its target stays.
    #[cfg(unix)]
    #[test]
    fn secret_perms_leave_a_symlink_target_alone() -> Result<()> {
        use std::os::unix::fs::{PermissionsExt as _, symlink};

        let dir = tmpdir("perms_symlink")?;
        let target = dir.join("target");
        fs::write(&target, b"PEM")?;
        fs::set_permissions(&target, Permissions::from_mode(0o644))?;
        let link = dir.join("link");
        symlink(&target, &link)?;
        ensure_secret_perms(&link)?;
        assert_eq!(fs::metadata(&target)?.permissions().mode() & 0o777, 0o644);
        fs::remove_dir_all(&dir)?;
        Ok(())
    }
}
