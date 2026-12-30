//! Refuse to write into system locations.
//!
//! Protects against a mistyped path or a wrong configuration, above all when
//! the client runs as root. It is not a sandbox: a path can change between
//! this check and the write, and reading is never restricted.
//!
//! There is no override, so the list holds only names that are fixed by the
//! kernel, the Filesystem Hierarchy Standard, the C library or OpenSSH.
//! Do not add paths that differ between distributions, such as cron or systemd
//! directories, or `/usr/lib`, where applications keep their own data.

use std::fs;
use std::path::{self, Path, PathBuf};
use tokio::task;

use anyhow::{Context as _, Result};

/// System locations with the same meaning on every Linux distribution. An
/// entry that does not exist is skipped.
#[cfg(target_os = "linux")]
const SYSTEM_PATHS: [&str; 9] = [
    "/dev",
    "/boot",
    "/bin",
    "/sbin",
    "/usr/bin",
    "/usr/sbin",
    "/etc/passwd",
    "/etc/group",
    "/etc/shadow",
];

/// Ordinary shared memory, although it is below `/dev`.
#[cfg(target_os = "linux")]
const SHARED_MEMORY: &str = "/dev/shm";

/// The same limit as the kernel's.
const MAX_SYMLINKS: u32 = 40;

/// Async form of [`check_blocking`].
///
/// # Errors
///
/// Fails if [`check_blocking`] rejects the path, or if the blocking task
/// panics or is cancelled.
// cancel-safe: only reads metadata.
pub(crate) async fn check(path: &Path) -> Result<()> {
    let owned = path.to_path_buf();
    task::spawn_blocking(move || check_blocking(&owned))
        .await
        .context("path check task panicked")?
}

/// Refuse outputs that are the account key or the same file as each other.
///
/// Each output is an option name and its path. The files need not exist.
///
/// # Errors
///
/// Fails if two of the files are the same (see [`is_same_file`]) or a path
/// cannot be resolved.
// cancel-safe: only reads metadata.
pub(crate) async fn check_distinct(account_key: &Path, outputs: &[(&str, &Path)]) -> Result<()> {
    for (index, (option, output)) in outputs.iter().enumerate() {
        if is_same_file(account_key, output).await? {
            anyhow::bail!(
                "{option} {} is the account key; choose another path",
                output.display()
            );
        }
        for (other_option, other) in outputs.iter().skip(index.saturating_add(1)) {
            if is_same_file(output, other).await? {
                anyhow::bail!(
                    "{option} {} and {other_option} {} are the same file; choose two paths",
                    output.display(),
                    other.display()
                );
            }
        }
    }
    Ok(())
}

/// Whether a write to `first` and one to `second` reach the same file, also
/// through symlinks and, on Unix, hard links. The files need not exist.
///
/// # Errors
///
/// Fails if a path cannot be made absolute, if resolving it follows too many
/// symlinks, or if the blocking task panics.
// cancel-safe: only reads metadata.
pub(crate) async fn is_same_file(first: &Path, second: &Path) -> Result<bool> {
    let paths = [first.to_path_buf(), second.to_path_buf()];
    task::spawn_blocking(move || {
        let [left, right] = &paths;
        Ok(real_path(left)? == real_path(right)? || is_hard_link(left, right))
    })
    .await
    .context("file comparison task panicked")?
}

/// The absolute path of the file that a write to `path` would reach.
///
/// # Errors
///
/// Fails if `path` is empty or resolving it follows too many symlinks.
pub(crate) fn real_path(path: &Path) -> Result<PathBuf> {
    let absolute =
        path::absolute(path).with_context(|| format!("invalid path {:?}", path.display()))?;
    resolve(&absolute, MAX_SYMLINKS)
}

/// Whether both paths exist and name the same file on disk.
#[cfg(unix)]
fn is_hard_link(first: &Path, second: &Path) -> bool {
    use std::os::unix::fs::MetadataExt as _;
    match (fs::metadata(first), fs::metadata(second)) {
        (Ok(left), Ok(right)) => left.dev() == right.dev() && left.ino() == right.ino(),
        _ => false,
    }
}

/// Hard links cannot be compared here: the standard library does not give
/// access to the file ID.
#[cfg(not(unix))]
const fn is_hard_link(first: &Path, second: &Path) -> bool {
    let _: (&Path, &Path) = (first, second);
    false
}

/// Does nothing: the list of system locations is for Linux.
///
/// # Errors
///
/// Never fails.
#[cfg(not(target_os = "linux"))]
#[expect(
    clippy::unnecessary_wraps,
    reason = "the same signature as the Linux version"
)]
pub(crate) const fn check_blocking(path: &Path) -> Result<()> {
    let _: &Path = path;
    Ok(())
}

/// Fail if `path` is in a system location. Does nothing except on Linux.
///
/// `path` may be a file or a directory and does not have to exist.
///
/// # Errors
///
/// Fails if `path` cannot be made absolute, if resolving symlinks exceeds
/// [`MAX_SYMLINKS`] levels, if the resolved path is on a system filesystem, if
/// either `path` or its resolved target has an `.ssh` component, or if the
/// resolved path is at or below a path in [`SYSTEM_PATHS`] other than
/// [`SHARED_MEMORY`].
#[cfg(target_os = "linux")]
pub(crate) fn check_blocking(path: &Path) -> Result<()> {
    let refuse = |reason: &str| {
        anyhow::bail!(
            "refusing to write to {}: {reason}; choose another path",
            path.display()
        )
    };
    let absolute = path::absolute(path)
        .with_context(|| format!("invalid output path {:?}", path.display()))?;
    let real = resolve(&absolute, MAX_SYMLINKS)?;

    if let Some(name) = system_filesystem(&real) {
        return refuse(&format!("it is on a system filesystem ({name})"));
    }
    if [&absolute, &real].iter().any(|candidate| {
        candidate
            .components()
            .any(|component| component.as_os_str() == ".ssh")
    }) {
        return refuse("it is in an SSH directory");
    }
    if is_below(&real, SHARED_MEMORY) {
        return Ok(());
    }
    SYSTEM_PATHS
        .iter()
        .find(|entry| is_below(&real, entry))
        .map_or(Ok(()), |entry| {
            refuse(&format!("{entry} is a system location"))
        })
}

/// Whether `real` is `entry` or below it. `entry` is resolved too, because
/// `/bin` is a directory on some distributions and a link to `/usr/bin` on
/// others.
#[cfg(target_os = "linux")]
fn is_below(real: &Path, entry: &str) -> bool {
    fs::canonicalize(entry).is_ok_and(|location| real.starts_with(location))
}

/// Where a write to `path` would end up. Unlike `canonicalize`, this works if
/// the file or its directories do not exist yet, and follows a symlink whose
/// target does not exist.
///
/// # Errors
///
/// Fails if resolving the path follows more than `symlinks_left` symlinks.
fn resolve(path: &Path, symlinks_left: u32) -> Result<PathBuf> {
    use std::path::Component;

    if let Ok(real) = fs::canonicalize(path) {
        return Ok(real);
    }
    let (Some(parent), Some(last)) = (path.parent(), path.components().next_back()) else {
        return Ok(path.to_path_buf());
    };
    if last == Component::ParentDir {
        let mut real = resolve(parent, symlinks_left)?;
        let _: bool = real.pop();
        return Ok(real);
    }
    if let Ok(target) = fs::read_link(path) {
        let left = symlinks_left
            .checked_sub(1)
            .with_context(|| format!("too many levels of symbolic links in {}", path.display()))?;
        return resolve(&parent.join(target), left);
    }
    Ok(resolve(parent, symlinks_left)?.join(last))
}

/// The name of the kernel filesystem that holds `real`, or its nearest
/// existing parent. `tmpfs` is not one of them: people keep keys in `/run`.
#[cfg(target_os = "linux")]
fn system_filesystem(real: &Path) -> Option<&'static str> {
    use nix::sys::statfs::{
        BPF_FS_MAGIC, CGROUP_SUPER_MAGIC, CGROUP2_SUPER_MAGIC, DEBUGFS_MAGIC, DEVPTS_SUPER_MAGIC,
        PROC_SUPER_MAGIC, SECURITYFS_MAGIC, SELINUX_MAGIC, SYSFS_MAGIC, TRACEFS_MAGIC, statfs,
    };

    let existing = real.ancestors().find(|ancestor| ancestor.exists())?;
    let kind = statfs(existing).ok()?.filesystem_type();
    [
        (PROC_SUPER_MAGIC, "proc"),
        (SYSFS_MAGIC, "sysfs"),
        (CGROUP_SUPER_MAGIC, "cgroup"),
        (CGROUP2_SUPER_MAGIC, "cgroup2"),
        (DEVPTS_SUPER_MAGIC, "devpts"),
        (DEBUGFS_MAGIC, "debugfs"),
        (TRACEFS_MAGIC, "tracefs"),
        (SECURITYFS_MAGIC, "securityfs"),
        (BPF_FS_MAGIC, "bpf"),
        (SELINUX_MAGIC, "selinuxfs"),
    ]
    .into_iter()
    .find_map(|(magic, name)| (magic == kind).then_some(name))
}

#[cfg(test)]
#[cfg(target_os = "linux")]
mod tests {
    #![expect(
        clippy::missing_errors_doc,
        clippy::missing_panics_doc,
        clippy::panic_in_result_fn,
        reason = "a test fails by panicking and has no published docs"
    )]
    #![expect(clippy::expect_used, reason = "a test fails by panicking")]

    use super::*;
    use alloc::collections::BTreeSet;
    use std::os::unix::fs::symlink;

    fn assert_refused(location: impl AsRef<Path>) {
        let path = location.as_ref();
        let err = check_blocking(path).expect_err(&format!("{} must be refused", path.display()));
        assert!(
            err.to_string().starts_with("refusing to write to"),
            "{err:#}"
        );
    }

    fn assert_allowed(location: impl AsRef<Path>) {
        let path = location.as_ref();
        let result = check_blocking(path);
        assert!(
            result.is_ok(),
            "{} must be allowed: {result:?}",
            path.display()
        );
    }

    #[test]
    fn system_filesystems_are_refused_by_type() {
        for path in [
            "/proc/x.pem",
            "/proc/sys/x.pem",
            "/sys/x.pem",
            "/dev/pts/x.pem",
        ] {
            assert_refused(path);
        }
    }

    /// The given path does not mention `/proc`.
    #[test]
    fn filesystem_type_is_checked_behind_a_symlink() -> Result<()> {
        let tmp = tempfile::tempdir()?;
        symlink("/proc", tmp.path().join("innocent"))?;
        assert_refused(tmp.path().join("innocent/x.pem"));
        Ok(())
    }

    #[test]
    fn system_paths_are_refused() {
        for path in [
            "/dev/x.pem",
            "/dev/null",
            "/bin/x.pem",
            "/sbin/x.pem",
            "/usr/bin/x.pem",
            "/usr/sbin/new/dir/x.pem",
            "/usr/bin",
            "/etc/passwd",
            "/etc/group",
            "/etc/shadow",
        ] {
            assert_refused(path);
        }
        // Not every container image has /boot.
        if Path::new("/boot").exists() {
            assert_refused("/boot/x.pem");
        }
    }

    #[test]
    fn usual_locations_are_allowed() {
        for path in [
            "cert.pem",
            "/etc/ssl/certs/x.pem",
            "/etc/ssl/private/x.key",
            "/etc/acme/account.key",
            "/etc/passwd.pem",
            "/usr/binary/x.pem",
            "/usr/lib/app/x.pem",
            "/usr/local/etc/x.pem",
            "/usr/share/nginx/html",
            "/var/www/html",
            "/run/acme/x.pem",
            "/dev/shm/x.pem",
            "/opt/etc/x.pem",
            "/no/such/dir/x.pem",
        ] {
            assert_allowed(path);
        }
    }

    /// Every certificate, key and web root path in the examples of the
    /// README files and of the configuration file.
    #[test]
    fn paths_from_the_readme_examples_are_allowed() {
        let documents = [
            include_str!("../README.md"),
            include_str!("../README-IMAGE.md"),
            include_str!("../README.RUS.md"),
            include_str!("../acme-client-rs.toml.example"),
        ];
        let paths: BTreeSet<&str> = documents
            .iter()
            .flat_map(|text| {
                text.split(|ch: char| ch.is_whitespace() || "\"'`()<>|,;=:".contains(ch))
            })
            .filter(|word| word.starts_with('/') && !word.starts_with("//"))
            .filter(|word| {
                [".pem", ".key", ".crt"]
                    .iter()
                    .any(|end| word.ends_with(end))
                    || word.starts_with("/var/www")
            })
            .collect();
        for expected in [
            "/etc/ssl/certs/example.com.pem",
            "/etc/ssl/private/example.com.key",
            "/etc/acme/account.key",
            "/data/account.key",
            "/var/www/acme",
        ] {
            assert!(paths.contains(expected), "{expected} not in {paths:?}");
        }
        for path in paths {
            assert_allowed(path);
        }
    }

    #[test]
    fn symlinks_are_followed() -> Result<()> {
        let tmp = tempfile::tempdir()?;
        let link = |target: &str, name: &str| symlink(target, tmp.path().join(name));
        link("/usr/bin", "dir")?;
        link("/etc/passwd", "file")?;
        // Its target does not exist, but writing would create it.
        link("/usr/bin/no-such-file", "dangling")?;
        link("dangling", "chain")?;
        link("loop", "loop")?;
        for name in ["dir/x.pem", "file", "dangling", "chain"] {
            assert_refused(tmp.path().join(name));
        }
        assert!(check_blocking(&tmp.path().join("loop")).is_err());

        fs::create_dir_all(tmp.path().join("real"))?;
        link("real", "good")?;
        assert_allowed(tmp.path().join("good/x.pem"));
        Ok(())
    }

    #[test]
    fn parent_components_are_resolved() -> Result<()> {
        let tmp = tempfile::tempdir()?;
        let up = "../".repeat(tmp.path().components().count() + 2);
        // `missing` would be created before the file is written.
        assert_refused(tmp.path().join("missing").join(&up).join("usr/bin/x.pem"));
        assert_refused(tmp.path().join(&up).join("etc/passwd"));
        assert_allowed(tmp.path().join("missing/../x.pem"));
        Ok(())
    }

    #[test]
    fn ssh_directories_are_refused() -> Result<()> {
        let tmp = tempfile::tempdir()?;
        assert_refused(tmp.path().join(".ssh/id_ed25519"));
        fs::create_dir_all(tmp.path().join(".ssh"))?;
        symlink(".ssh", tmp.path().join("keys"))?;
        assert_refused(tmp.path().join("keys/x.pem"));
        assert_allowed(tmp.path().join("my.ssh/x.pem"));
        Ok(())
    }
}
