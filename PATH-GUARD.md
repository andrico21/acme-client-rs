# Path guard: task file

Refuse to write into system locations on Linux, as 3 small tasks. Apply it **after** all tasks of [`PQC-PHASE-0.md`](PQC-PHASE-0.md) and **before** any other code change. Every patch and expected result below comes from a real run.

## What it does

Every file the client writes, and `--challenge-dir`, is checked. **There is no override.** Refused:

| Location | Why it is the same on every distribution |
|---|---|
| Filesystem types `proc`, `sysfs`, `cgroup`, `cgroup2`, `devpts`, `debugfs`, `tracefs`, `securityfs`, `bpf`, `selinuxfs` | Reported by the kernel, wherever they are mounted |
| `/dev`, except `/dev/shm` | Its type is usually plain `tmpfs`, like `/run`, so it needs a path |
| `/boot`, `/bin`, `/sbin`, `/usr/bin`, `/usr/sbin` | Filesystem Hierarchy Standard |
| `/etc/passwd`, `/etc/group`, `/etc/shadow` | Fixed by the C library |
| Any directory named `.ssh` | OpenSSH default |

- Symlinks are resolved in the output path and in the list, so `/bin` works both as a directory and as a link to `/usr/bin`.
- An entry that does not exist is skipped. For a new file, the nearest existing directory is checked.
- Reading is not restricted, and hooks are not affected. Windows and macOS behave as before.
- It catches mistakes. It is not a sandbox: a path can change between the check and the write.

**Do not add** cron, sudoers, PAM, systemd, `/etc/profile.d` or `/usr/lib` to the list. They differ between distributions or hold application data, and without an override a wrong entry blocks a valid setup.

## Rules

1. Do the tasks **in order**, one commit per task (Task 0 has none). Run each command block as it is. If your own instructions require a trailer such as `Co-Authored-By`, add it to the commit messages.
2. **See the test fail first.** Go on only if it fails for the reason shown. File names, line numbers and process ids may differ. Test results also end with counts such as `3 ignored; 0 measured`, which are left out here.
3. **Never** change a test, an expected result or a lint setting to make a check pass. Never use `--force`, `--no-verify` or `git add -A`.
4. Change only what the patches change. If you notice another problem, write it in your report.
5. Do not push, tag, publish or change the version. The maintainer does that.
6. The patches pass the lints this repository uses today. They do **not** meet the stricter lint profile of the [universal Rust guidelines](https://github.com/andrico21/rust-guidelines) everywhere. That gap is known, and a separate migration closes it. Do not fix it here.

**One known exception.** Older tests that start hook scripts sometimes fail, with or without this change, because of a race between tests ("Text file busy"). Their names start with `cleanup::tests::` or `handlers::hooks::tests::`.
If `check` fails **only** in such tests, run it again, at most twice, and mention it in your report. If it still fails, stop.

**Stop and report**, without trying your own fix, if:
- a patch does not apply (except `G3-changelog`, see Task 3);
- a test passes where this file says it fails, or fails for another reason;
- a check fails after the "fix" step;
- a command needs something that is not installed.

In the report, give the task number, the command and its last 30 lines of output.

**To undo a step** that is not committed yet: `bash .git/pg.sh undo <patch>`, latest patch first. To undo a finished task: `git revert <commit>`, latest task first.

## Task 0: prepare

You need Linux, Rust 1.101 or newer with `rustfmt` and `clippy`, a C compiler, Python 3 and about 6 GB of free disk space. Podman is needed only for the final check.

**Step 1: check the starting point.** This must print `BASELINE OK`. It compares the code itself, so nothing else is needed to prove that Phase 0 is applied. If it does not print that, Phase 0 is missing or the code has changed since: stop.

```sh
[ "$(git rev-parse HEAD:src HEAD:tests | tr '\n' ' ')" = "0dde3db60ffcdb426cbc766a36dda947f033991a b7a014c96a1dbc1d2307381066370a6430782a46 " ] && git diff --quiet HEAD -- src tests Cargo.toml Cargo.lock && echo 'BASELINE OK'
```

**Step 2: create a branch and the helper script.** Branch from the commit you just checked, whatever its branch is called. The helper lives in `.git/`, so it is never committed. It copies a patch out of this file, which avoids typing mistakes.

```sh
git switch -c feat/path-guard
cat > .git/pg.sh <<'HELPER'
set -euo pipefail
cd "$(git rev-parse --show-toplevel)"
patch_text() {
  awk -v want="<!-- patch: $1 -->" '
    $0 == want { found = 1; next }
    found && /^~~~~/ { if (inside) exit; inside = 1; next }
    found && inside { print }' PATH-GUARD.md
}
case "$1" in
  apply|undo)
    [ -n "$(patch_text "$2")" ] || { echo "no patch named $2"; exit 1; }
    if [ "$1" = apply ]; then patch_text "$2" | git apply --index -
    else patch_text "$2" | git apply --index -R -; fi
    echo "$1 $2: OK" ;;
  check)
    git diff --quiet -- src tests .github Cargo.toml Cargo.lock README.md README.RUS.md README-IMAGE.md CHANGELOG.md ||
      { echo 'there are changes that no patch made'; exit 1; }
    cargo fmt --all -- --check
    cargo clippy --quiet --locked --all-targets --all-features -- -D warnings
    cargo test --locked >target/pg-test.log 2>&1 ||
      { tail -n 30 target/pg-test.log; echo 'TESTS FAILED'; exit 1; }
    grep '^test result' target/pg-test.log
    cargo build --quiet --locked
    ACME_BIN=target/debug/acme-client-rs python3 tests/lint-docs.py
    echo 'ALL CHECKS PASSED' ;;
  *) echo 'usage: pg.sh apply|undo <patch> | check'; exit 1 ;;
esac
HELPER
bash .git/pg.sh check
```

**Expected:** `270 passed; 0 failed`, then `ALL CHECKS PASSED`.

---

## Task 1: the check, used for key files and `run` outputs

Files: new `src/path_guard.rs`, `src/main.rs`, `src/fs_secure.rs`.

**Step 1: add the tests** and an empty check that allows everything.

<!-- patch: G1-red -->
~~~~diff
diff --git a/src/fs_secure.rs b/src/fs_secure.rs
index 6f085dd..d536950 100644
--- a/src/fs_secure.rs
+++ b/src/fs_secure.rs
@@ -329,6 +329,21 @@ mod tests {
         Ok(())
     }
 
+    #[cfg(target_os = "linux")]
+    #[test]
+    fn system_locations_are_refused() {
+        // Not even root can create a file here if the check is missing.
+        let path = Path::new("/proc/acme-test.pem");
+        for result in [
+            write_secret_file(path, b"x", Overwrite::Allow),
+            check_secret_target(path),
+            check_plain_target(path),
+        ] {
+            let err = result.map_or_else(|e| format!("{e:#}"), |()| "no error".to_owned());
+            assert!(err.contains("refusing to write to"), "{err}");
+        }
+    }
+
     #[test]
     fn refuses_overwrite_without_force() -> Result<()> {
         let dir = tmpdir("refuses_overwrite")?;
diff --git a/src/main.rs b/src/main.rs
index 56ef510..793c63e 100644
--- a/src/main.rs
+++ b/src/main.rs
@@ -20,6 +20,7 @@ mod hook_check;
 mod jws;
 #[macro_use]
 mod output;
+mod path_guard;
 mod run_dispatch;
 mod sanitize;
 #[cfg(test)]
diff --git a/src/path_guard.rs b/src/path_guard.rs
new file mode 100644
index 0000000..eb81210
--- /dev/null
+++ b/src/path_guard.rs
@@ -0,0 +1,157 @@
+//! Refuse to write into system locations.
+//!
+//! Protects against a mistyped path or a wrong configuration, above all when
+//! the client runs as root. It is not a sandbox: a path can change between
+//! this check and the write, and reading is never restricted.
+//!
+//! There is no override, so the list holds only names that are fixed by the
+//! kernel, the Filesystem Hierarchy Standard, the C library or OpenSSH.
+//! Do not add paths that differ between distributions, such as cron or systemd
+//! directories, or `/usr/lib`, where applications keep their own data.
+
+use std::path::Path;
+
+use anyhow::Result;
+
+/// Fail if `path` is in a system location. Does nothing except on Linux.
+///
+/// `path` may be a file or a directory and does not have to exist.
+pub(crate) fn check_blocking(path: &Path) -> Result<()> {
+    let _ = path;
+    Ok(())
+}
+
+#[cfg(all(test, target_os = "linux"))]
+mod tests {
+    #![expect(clippy::expect_used, reason = "a test fails by panicking")]
+
+    use super::*;
+    use std::os::unix::fs::symlink;
+
+    fn assert_refused(path: impl AsRef<Path>) {
+        let path = path.as_ref();
+        let err = check_blocking(path).expect_err(&format!("{} must be refused", path.display()));
+        assert!(
+            err.to_string().starts_with("refusing to write to"),
+            "{err:#}"
+        );
+    }
+
+    fn assert_allowed(path: impl AsRef<Path>) {
+        let path = path.as_ref();
+        let result = check_blocking(path);
+        assert!(
+            result.is_ok(),
+            "{} must be allowed: {result:?}",
+            path.display()
+        );
+    }
+
+    #[test]
+    fn system_filesystems_are_refused_by_type() {
+        for path in [
+            "/proc/x.pem",
+            "/proc/sys/x.pem",
+            "/sys/x.pem",
+            "/dev/pts/x.pem",
+        ] {
+            assert_refused(path);
+        }
+    }
+
+    /// The given path does not mention `/proc`.
+    #[test]
+    fn filesystem_type_is_checked_behind_a_symlink() -> Result<()> {
+        let tmp = tempfile::tempdir()?;
+        symlink("/proc", tmp.path().join("innocent"))?;
+        assert_refused(tmp.path().join("innocent/x.pem"));
+        Ok(())
+    }
+
+    #[test]
+    fn system_paths_are_refused() {
+        for path in [
+            "/dev/x.pem",
+            "/dev/null",
+            "/bin/x.pem",
+            "/sbin/x.pem",
+            "/usr/bin/x.pem",
+            "/usr/sbin/new/dir/x.pem",
+            "/usr/bin",
+            "/etc/passwd",
+            "/etc/group",
+            "/etc/shadow",
+        ] {
+            assert_refused(path);
+        }
+        // Not every container image has /boot.
+        if Path::new("/boot").exists() {
+            assert_refused("/boot/x.pem");
+        }
+    }
+
+    #[test]
+    fn usual_locations_are_allowed() {
+        for path in [
+            "cert.pem",
+            "/etc/ssl/certs/x.pem",
+            "/etc/ssl/private/x.key",
+            "/etc/acme/account.key",
+            "/etc/passwd.pem",
+            "/usr/binary/x.pem",
+            "/usr/lib/app/x.pem",
+            "/usr/local/etc/x.pem",
+            "/usr/share/nginx/html",
+            "/var/www/html",
+            "/run/acme/x.pem",
+            "/dev/shm/x.pem",
+            "/opt/etc/x.pem",
+            "/no/such/dir/x.pem",
+        ] {
+            assert_allowed(path);
+        }
+    }
+
+    #[test]
+    fn symlinks_are_followed() -> Result<()> {
+        let tmp = tempfile::tempdir()?;
+        let link = |target: &str, name: &str| symlink(target, tmp.path().join(name));
+        link("/usr/bin", "dir")?;
+        link("/etc/passwd", "file")?;
+        // Its target does not exist, but writing would create it.
+        link("/usr/bin/no-such-file", "dangling")?;
+        link("dangling", "chain")?;
+        link("loop", "loop")?;
+        for name in ["dir/x.pem", "file", "dangling", "chain"] {
+            assert_refused(tmp.path().join(name));
+        }
+        assert!(check_blocking(&tmp.path().join("loop")).is_err());
+
+        std::fs::create_dir(tmp.path().join("real"))?;
+        link("real", "good")?;
+        assert_allowed(tmp.path().join("good/x.pem"));
+        Ok(())
+    }
+
+    #[test]
+    fn parent_components_are_resolved() -> Result<()> {
+        let tmp = tempfile::tempdir()?;
+        let up = "../".repeat(tmp.path().components().count() + 2);
+        // `missing` would be created before the file is written.
+        assert_refused(tmp.path().join("missing").join(&up).join("usr/bin/x.pem"));
+        assert_refused(tmp.path().join(&up).join("etc/passwd"));
+        assert_allowed(tmp.path().join("missing/../x.pem"));
+        Ok(())
+    }
+
+    #[test]
+    fn ssh_directories_are_refused() -> Result<()> {
+        let tmp = tempfile::tempdir()?;
+        assert_refused(tmp.path().join(".ssh/id_ed25519"));
+        std::fs::create_dir(tmp.path().join(".ssh"))?;
+        symlink(".ssh", tmp.path().join("keys"))?;
+        assert_refused(tmp.path().join("keys/x.pem"));
+        assert_allowed(tmp.path().join("my.ssh/x.pem"));
+        Ok(())
+    }
+}
~~~~

```sh
bash .git/pg.sh apply G1-red
cargo test --locked -- path_guard system_locations 2>&1 | tail -n 16
```

**Expected: it FAILS**, with these seven tests and this result:

```text
    fs_secure::tests::system_locations_are_refused
    path_guard::tests::filesystem_type_is_checked_behind_a_symlink
    path_guard::tests::parent_components_are_resolved
    path_guard::tests::ssh_directories_are_refused
    path_guard::tests::symlinks_are_followed
    path_guard::tests::system_filesystems_are_refused_by_type
    path_guard::tests::system_paths_are_refused
test result: FAILED. 1 passed; 7 failed
```

`usual_locations_are_allowed` passes from the start: it guards against refusing too much.

**Step 2: write the check.**

<!-- patch: G1-green -->
~~~~diff
diff --git a/src/fs_secure.rs b/src/fs_secure.rs
index d536950..5fb0967 100644
--- a/src/fs_secure.rs
+++ b/src/fs_secure.rs
@@ -24,6 +24,7 @@ pub(crate) enum Overwrite {
 /// out of scope for this client; the atomic-rename + no-overwrite checks
 /// still apply).
 pub(crate) fn write_secret_file(path: &Path, contents: &[u8], overwrite: Overwrite) -> Result<()> {
+    crate::path_guard::check_blocking(path)?;
     if overwrite == Overwrite::Forbid {
         match std::fs::symlink_metadata(path) {
             Ok(_) => bail!(
@@ -98,6 +99,7 @@ fn check_can_create(path: &Path) -> Result<()> {
 /// Check that [`write_secret_file`] with [`Overwrite::Allow`] could write
 /// `path`, without changing it.
 pub(crate) fn check_secret_target(path: &Path) -> Result<()> {
+    crate::path_guard::check_blocking(path)?;
     if let Ok(meta) = std::fs::symlink_metadata(path) {
         if meta.file_type().is_symlink() {
             bail!(
@@ -114,6 +116,7 @@ pub(crate) fn check_secret_target(path: &Path) -> Result<()> {
 
 /// Check that `std::fs::write` could write `path`, without changing it.
 pub(crate) fn check_plain_target(path: &Path) -> Result<()> {
+    crate::path_guard::check_blocking(path)?;
     match std::fs::metadata(path) {
         Ok(meta) if meta.is_dir() => bail!("{} is a directory", path.display()),
         Ok(meta) if meta.is_file() => std::fs::OpenOptions::new()
diff --git a/src/path_guard.rs b/src/path_guard.rs
index eb81210..d462314 100644
--- a/src/path_guard.rs
+++ b/src/path_guard.rs
@@ -13,14 +13,137 @@ use std::path::Path;
 
 use anyhow::Result;
 
+/// System locations with the same meaning on every Linux distribution. An
+/// entry that does not exist is skipped.
+#[cfg(target_os = "linux")]
+const SYSTEM_PATHS: [&str; 9] = [
+    "/dev",
+    "/boot",
+    "/bin",
+    "/sbin",
+    "/usr/bin",
+    "/usr/sbin",
+    "/etc/passwd",
+    "/etc/group",
+    "/etc/shadow",
+];
+
+/// Ordinary shared memory, although it is below `/dev`.
+#[cfg(target_os = "linux")]
+const SHARED_MEMORY: &str = "/dev/shm";
+
+/// The same limit as the kernel's.
+#[cfg(target_os = "linux")]
+const MAX_SYMLINKS: u32 = 40;
+
 /// Fail if `path` is in a system location. Does nothing except on Linux.
 ///
 /// `path` may be a file or a directory and does not have to exist.
+#[cfg(not(target_os = "linux"))]
 pub(crate) fn check_blocking(path: &Path) -> Result<()> {
     let _ = path;
     Ok(())
 }
 
+/// Fail if `path` is in a system location. Does nothing except on Linux.
+///
+/// `path` may be a file or a directory and does not have to exist.
+#[cfg(target_os = "linux")]
+pub(crate) fn check_blocking(path: &Path) -> Result<()> {
+    use anyhow::Context;
+
+    let refuse = |reason: &str| {
+        anyhow::bail!(
+            "refusing to write to {}: {reason}; choose another path",
+            path.display()
+        )
+    };
+    let absolute = std::path::absolute(path)
+        .with_context(|| format!("invalid output path {:?}", path.display()))?;
+    let real = resolve(&absolute, MAX_SYMLINKS)?;
+
+    if let Some(name) = system_filesystem(&real) {
+        return refuse(&format!("it is on a system filesystem ({name})"));
+    }
+    if [&absolute, &real]
+        .iter()
+        .any(|p| p.components().any(|c| c.as_os_str() == ".ssh"))
+    {
+        return refuse("it is in an SSH directory");
+    }
+    if is_below(&real, SHARED_MEMORY) {
+        return Ok(());
+    }
+    match SYSTEM_PATHS.iter().find(|entry| is_below(&real, entry)) {
+        Some(entry) => refuse(&format!("{entry} is a system location")),
+        None => Ok(()),
+    }
+}
+
+/// Whether `real` is `entry` or below it. `entry` is resolved too, because
+/// `/bin` is a directory on some distributions and a link to `/usr/bin` on
+/// others.
+#[cfg(target_os = "linux")]
+fn is_below(real: &Path, entry: &str) -> bool {
+    std::fs::canonicalize(entry).is_ok_and(|entry| real.starts_with(entry))
+}
+
+/// Where a write to `path` would end up. Unlike `canonicalize`, this works if
+/// the file or its directories do not exist yet, and follows a symlink whose
+/// target does not exist.
+#[cfg(target_os = "linux")]
+fn resolve(path: &Path, symlinks_left: u32) -> Result<std::path::PathBuf> {
+    use std::path::Component;
+
+    if let Ok(real) = std::fs::canonicalize(path) {
+        return Ok(real);
+    }
+    let (Some(parent), Some(last)) = (path.parent(), path.components().next_back()) else {
+        return Ok(path.to_path_buf());
+    };
+    if last == Component::ParentDir {
+        let mut real = resolve(parent, symlinks_left)?;
+        real.pop();
+        return Ok(real);
+    }
+    if let Ok(target) = std::fs::read_link(path) {
+        anyhow::ensure!(
+            symlinks_left > 0,
+            "too many levels of symbolic links in {}",
+            path.display()
+        );
+        return resolve(&parent.join(target), symlinks_left - 1);
+    }
+    Ok(resolve(parent, symlinks_left)?.join(last))
+}
+
+/// The name of the kernel filesystem that holds `real`, or its nearest
+/// existing parent. `tmpfs` is not one of them: people keep keys in `/run`.
+#[cfg(target_os = "linux")]
+fn system_filesystem(real: &Path) -> Option<&'static str> {
+    use nix::sys::statfs::{
+        BPF_FS_MAGIC, CGROUP_SUPER_MAGIC, CGROUP2_SUPER_MAGIC, DEBUGFS_MAGIC, DEVPTS_SUPER_MAGIC,
+        PROC_SUPER_MAGIC, SECURITYFS_MAGIC, SELINUX_MAGIC, SYSFS_MAGIC, TRACEFS_MAGIC, statfs,
+    };
+
+    let existing = real.ancestors().find(|p| p.exists())?;
+    let kind = statfs(existing).ok()?.filesystem_type();
+    [
+        (PROC_SUPER_MAGIC, "proc"),
+        (SYSFS_MAGIC, "sysfs"),
+        (CGROUP_SUPER_MAGIC, "cgroup"),
+        (CGROUP2_SUPER_MAGIC, "cgroup2"),
+        (DEVPTS_SUPER_MAGIC, "devpts"),
+        (DEBUGFS_MAGIC, "debugfs"),
+        (TRACEFS_MAGIC, "tracefs"),
+        (SECURITYFS_MAGIC, "securityfs"),
+        (BPF_FS_MAGIC, "bpf"),
+        (SELINUX_MAGIC, "selinuxfs"),
+    ]
+    .into_iter()
+    .find_map(|(magic, name)| (magic == kind).then_some(name))
+}
+
 #[cfg(all(test, target_os = "linux"))]
 mod tests {
     #![expect(clippy::expect_used, reason = "a test fails by panicking")]
~~~~

```sh
bash .git/pg.sh apply G1-green
cargo test --locked -- path_guard system_locations 2>&1 | tail -n 5
```

**Expected: it PASSES**, `8 passed; 0 failed`.

Then the full check. It must end with `ALL CHECKS PASSED`, after a line that says `278 passed; 0 failed`:

```sh
bash .git/pg.sh check
```

**Commit.**

```sh
git commit -q -m 'feat: refuse to write keys and certificates into system locations' && git log --oneline -1
```

---

## Task 2: `run` first, `download-cert` and challenge files

Files: `src/path_guard.rs`, `src/challenge.rs`, `src/handlers/order.rs`, `src/handlers/run_flow/{preflight,flow_tests}.rs`.

`run` must refuse before it creates an account key or contacts the CA. `download-cert` and the challenge files do not use the functions from Task 1.

**Step 1: add the tests.**

<!-- patch: G2-red -->
~~~~diff
diff --git a/src/challenge.rs b/src/challenge.rs
index 96ba848..3404288 100644
--- a/src/challenge.rs
+++ b/src/challenge.rs
@@ -593,6 +593,23 @@ mod tests {
 
     use std::time::Duration;
 
+    #[cfg(target_os = "linux")]
+    #[test]
+    fn challenge_file_is_refused_in_system_locations() -> anyhow::Result<()> {
+        // The directory is fine, but `.well-known` leads to a system location.
+        let tmp = tempfile::tempdir()?;
+        std::os::unix::fs::symlink("/proc", tmp.path().join(".well-known"))?;
+        let token = crate::types::ChallengeToken::try_from("token".to_owned())?;
+        let file = super::http01::challenge_file_path(tmp.path(), &token);
+        let err = super::http01::write_challenge_file_blocking(&file, "x")
+            .expect_err("the challenge file must be refused");
+        assert!(
+            format!("{err:#}").contains("refusing to write to"),
+            "{err:#}"
+        );
+        Ok(())
+    }
+
     #[test]
     fn dns01_record_name_strips_wildcard_prefix() -> anyhow::Result<()> {
         let wildcard = crate::types::DnsName::parse("*.example.com")?;
diff --git a/src/handlers/run_flow/flow_tests.rs b/src/handlers/run_flow/flow_tests.rs
index add039c..9018391 100644
--- a/src/handlers/run_flow/flow_tests.rs
+++ b/src/handlers/run_flow/flow_tests.rs
@@ -499,3 +499,75 @@ async fn other_order_errors_are_not_retried() -> Result<()> {
     assert_eq!(flow.orders()?.len(), 1);
     Ok(())
 }
+
+/// A path that not even root can write to if the check is missing.
+#[cfg(target_os = "linux")]
+const SYSTEM_PATH: &str = "/proc/acme-test";
+
+#[cfg(target_os = "linux")]
+#[tokio::test]
+async fn system_locations_refused_before_anything_happens() -> Result<()> {
+    let system = Path::new(SYSTEM_PATH);
+    for (option, cert, key, extra) in [
+        ("--cert-output", Some(system), None, vec![]),
+        ("--key-output", None, Some(system), vec![]),
+        (
+            "--challenge-dir",
+            None,
+            None,
+            vec!["--challenge-dir", SYSTEM_PATH],
+        ),
+    ] {
+        let flow = Flow::new().await?;
+        std::fs::remove_file(flow.path("account.key"))?;
+        let mut args = vec!["--generate-account-key-if-missing"];
+        args.extend(extra);
+        let result = flow
+            .run_to(
+                cert.unwrap_or(&flow.path("cert.pem")),
+                key.unwrap_or(&flow.path("key.pem")),
+                &args,
+            )
+            .await;
+        assert!(
+            !flow.path("account.key").exists(),
+            "{option}: no account key may be created"
+        );
+        assert!(
+            collect_captured(&flow.requests)?.is_empty(),
+            "{option}: the CA may not be contacted"
+        );
+        let err = error_of(result);
+        assert!(err.contains(option), "{err}");
+        assert!(err.contains("refusing to write to"), "{err}");
+    }
+    Ok(())
+}
+
+#[cfg(target_os = "linux")]
+#[tokio::test]
+async fn download_cert_refuses_system_locations() -> Result<()> {
+    let flow = Flow::new().await?;
+    let directory = format!("{}/directory", flow.base);
+    let account_key = flow.path("account.key").display().to_string();
+    let cli = <Cli as clap::Parser>::try_parse_from([
+        "acme-client-rs",
+        "--insecure",
+        "--silent",
+        "--directory",
+        &directory,
+        "--account-key",
+        &account_key,
+        "list-profiles",
+    ])?;
+    let url = format!("{}/cert/1", flow.base);
+    let result =
+        crate::handlers::order::cmd_download_cert(&cli, &url, Path::new(SYSTEM_PATH)).await;
+    let err = error_of(result);
+    assert!(err.contains("refusing to write to"), "{err}");
+    assert!(
+        collect_captured(&flow.requests)?.is_empty(),
+        "the CA may not be contacted"
+    );
+    Ok(())
+}
~~~~

```sh
bash .git/pg.sh apply G2-red
cargo test --locked -- system_locations 2>&1 | tail -n 32
```

**Expected: it FAILS**, with these lines in the output (the order can differ):

```text
failed to create challenge directory /tmp/<random>/.well-known/acme-challenge: No such file or directory (os error 2)
--cert-output: no account key may be created
failed to write certificate to /proc/acme-test: No such file or directory (os error 2)
test result: FAILED. 1 passed; 3 failed
```

**Step 2: add the checks.**

<!-- patch: G2-green -->
~~~~diff
diff --git a/src/challenge.rs b/src/challenge.rs
index 3404288..564e821 100644
--- a/src/challenge.rs
+++ b/src/challenge.rs
@@ -64,6 +64,7 @@ pub(crate) mod http01 {
         let well_known = file_path
             .parent()
             .with_context(|| format!("challenge path {} has no parent", file_path.display()))?;
+        crate::path_guard::check_blocking(file_path)?;
         std::fs::create_dir_all(well_known).with_context(|| {
             format!(
                 "failed to create challenge directory {}",
diff --git a/src/handlers/order.rs b/src/handlers/order.rs
index 79dec81..74f1280 100644
--- a/src/handlers/order.rs
+++ b/src/handlers/order.rs
@@ -323,6 +323,7 @@ pub(crate) async fn cmd_poll_order(cli: &Cli, url: &str) -> Result<()> {
 // download and write loses the issued cert (re-download possible only if
 // the URL is preserved externally).
 pub(crate) async fn cmd_download_cert(cli: &Cli, url: &str, output: &Path) -> Result<()> {
+    crate::path_guard::check(output).await?;
     let (tls, net) = crate::client::policies_from_cli_flags(crate::client::NetFlags {
         insecure: cli.insecure,
         allow_private_network: cli.allow_private_network,
diff --git a/src/handlers/run_flow/preflight.rs b/src/handlers/run_flow/preflight.rs
index d82f1b3..aeea37c 100644
--- a/src/handlers/run_flow/preflight.rs
+++ b/src/handlers/run_flow/preflight.rs
@@ -17,6 +17,19 @@ use crate::handlers::account::cmd_generate_key;
 
 // NOT cancel-safe: writes account-key file via cmd_generate_key.
 pub(super) async fn run(cli: &Cli, args: &RunArgs) -> Result<()> {
+    // First, so that not even an account key is created before a refusal.
+    for (option, path) in [
+        ("--cert-output", Some(&args.cert_output)),
+        ("--key-output", Some(&args.key_output)),
+        ("--challenge-dir", args.challenge_dir.as_ref()),
+    ] {
+        if let Some(path) = path {
+            crate::path_guard::check(path)
+                .await
+                .with_context(|| format!("cannot use {option}"))?;
+        }
+    }
+
     crate::hook_check::validate_all_hooks(
         &[
             ("dns_hook", args.dns_hook.as_deref()),
diff --git a/src/path_guard.rs b/src/path_guard.rs
index d462314..e46d239 100644
--- a/src/path_guard.rs
+++ b/src/path_guard.rs
@@ -11,7 +11,7 @@
 
 use std::path::Path;
 
-use anyhow::Result;
+use anyhow::{Context, Result};
 
 /// System locations with the same meaning on every Linux distribution. An
 /// entry that does not exist is skipped.
@@ -36,6 +36,15 @@ const SHARED_MEMORY: &str = "/dev/shm";
 #[cfg(target_os = "linux")]
 const MAX_SYMLINKS: u32 = 40;
 
+/// Async form of [`check_blocking`].
+// cancel-safe: only reads metadata.
+pub(crate) async fn check(path: &Path) -> Result<()> {
+    let path = path.to_path_buf();
+    tokio::task::spawn_blocking(move || check_blocking(&path))
+        .await
+        .context("path check task panicked")?
+}
+
 /// Fail if `path` is in a system location. Does nothing except on Linux.
 ///
 /// `path` may be a file or a directory and does not have to exist.
@@ -50,8 +59,6 @@ pub(crate) fn check_blocking(path: &Path) -> Result<()> {
 /// `path` may be a file or a directory and does not have to exist.
 #[cfg(target_os = "linux")]
 pub(crate) fn check_blocking(path: &Path) -> Result<()> {
-    use anyhow::Context;
-
     let refuse = |reason: &str| {
         anyhow::bail!(
             "refusing to write to {}: {reason}; choose another path",
~~~~

```sh
bash .git/pg.sh apply G2-green
cargo test --locked -- system_locations 2>&1 | tail -n 5
```

**Expected: it PASSES**, `4 passed; 0 failed`.

Then the full check, with `281 passed; 0 failed`:

```sh
bash .git/pg.sh check
```

**Commit.**

```sh
git commit -q -m 'feat: check output paths before run, download-cert and challenge files' && git log --oneline -1
```

---

## Task 3: Pebble test, documentation and changelog

Files: `tests/test.sh`, the three READMEs, `CHANGELOG.md`.

**Step 1: apply both patches.** If only `G3-changelog` does not apply, a release has emptied the `[Unreleased]` section: add the lines that start with `+` under `## [Unreleased]`, `### Changed`, by hand, then run `git add CHANGELOG.md`.

<!-- patch: G3-docs -->
~~~~diff
diff --git a/README-IMAGE.md b/README-IMAGE.md
index 1a4657c..86bf416 100644
--- a/README-IMAGE.md
+++ b/README-IMAGE.md
@@ -1103,6 +1103,15 @@ Global options can be placed before or after the subcommand.
 | `--profile <NAME>` | - | Certificate profile to request (draft-ietf-acme-profiles-01) |
 | `--force` | `false` | Overwrite the `--key-output` file even if there is no certificate at `--cert-output` (default: refuse to clobber an existing private key). A renewal replaces the key without this flag; use `--reuse-key` to keep the key. A key file that is itself a bind mount cannot be replaced: mount its directory instead |
 
+**Refused output locations (Linux).** No command writes to these places, and there is no option to change that. This includes `--challenge-dir`. Symlinks are followed first; reading is not restricted.
+
+- system filesystems wherever they are mounted: `proc`, `sysfs`, `cgroup`, `devpts`, `debugfs`, `tracefs`, `securityfs`, `bpf`, `selinuxfs`
+- `/dev` (except `/dev/shm`), `/boot`, `/bin`, `/sbin`, `/usr/bin`, `/usr/sbin`
+- `/etc/passwd`, `/etc/group`, `/etc/shadow`
+- any directory named `.ssh`
+
+This catches mistakes; it is not a sandbox. To print the certificate, use `--print-cert` instead of `--cert-output /dev/stdout`.
+
 ### Key Rollover (RFC 8555 §7.3.5)
 
 Rotate your account key without creating a new account. Both keys must be in the mounted volume:
diff --git a/README.RUS.md b/README.RUS.md
index 8d96b3d..f65c48e 100644
--- a/README.RUS.md
+++ b/README.RUS.md
@@ -1355,6 +1355,15 @@ PEBBLE_VA_ALWAYS_VALID=1 pebble -config ./test/config/pebble-config.json
 | `--generate-account-key-if-missing` | `false` | Создать ключ аккаунта по пути `--account-key`, если такого файла нет, и продолжить выпуск. Позволяет свернуть шаг `generate-key` в одну команду для контейнеров и CI. Существующий ключ используется без изменений. |
 | `--account-key-algorithm <ALG>` | `es256` | Алгоритм ключа, создаваемого через `--generate-account-key-if-missing`: `es256`, `es384`, `es512`, `rsa2048`, `rsa4096`, `ed25519`. Игнорируется, если ключ уже существует. |
 
+**Запрещённые места для записи (Linux).** Ни одна команда не пишет в эти места, и опции, которая это отключает, нет. Это относится и к `--challenge-dir`. Символические ссылки сначала раскрываются; чтение не ограничено.
+
+- системные файловые системы, где бы они ни были смонтированы: `proc`, `sysfs`, `cgroup`, `devpts`, `debugfs`, `tracefs`, `securityfs`, `bpf`, `selinuxfs`
+- `/dev` (кроме `/dev/shm`), `/boot`, `/bin`, `/sbin`, `/usr/bin`, `/usr/sbin`
+- `/etc/passwd`, `/etc/group`, `/etc/shadow`
+- любой каталог с именем `.ssh`
+
+Это защита от ошибок, а не песочница. Чтобы вывести сертификат, используйте `--print-cert` вместо `--cert-output /dev/stdout`.
+
 <details>
 <summary><strong>Ротация ключей (RFC 8555 Section 7.3.5)</strong></summary>
 
diff --git a/README.md b/README.md
index df496e9..0328cc2 100644
--- a/README.md
+++ b/README.md
@@ -1384,6 +1384,15 @@ Global options can be placed before or after the subcommand.
 | `--generate-account-key-if-missing` | `false` | Generate the account key at `--account-key` if that file does not exist, then proceed with issuance. Folds the `generate-key` bootstrap into a single command for containers and CI. An existing key is reused unchanged. |
 | `--account-key-algorithm <ALG>` | `es256` | Algorithm for the key created by `--generate-account-key-if-missing`: `es256`, `es384`, `es512`, `rsa2048`, `rsa4096`, `ed25519`. Ignored if the key already exists. |
 
+**Refused output locations (Linux).** No command writes to these places, and there is no option to change that. This includes `--challenge-dir`. Symlinks are followed first; reading is not restricted.
+
+- system filesystems wherever they are mounted: `proc`, `sysfs`, `cgroup`, `devpts`, `debugfs`, `tracefs`, `securityfs`, `bpf`, `selinuxfs`
+- `/dev` (except `/dev/shm`), `/boot`, `/bin`, `/sbin`, `/usr/bin`, `/usr/sbin`
+- `/etc/passwd`, `/etc/group`, `/etc/shadow`
+- any directory named `.ssh`
+
+This catches mistakes; it is not a sandbox. To print the certificate, use `--print-cert` instead of `--cert-output /dev/stdout`.
+
 <details>
 <summary><strong>Key Rollover (RFC 8555 Section 7.3.5)</strong></summary>
 
diff --git a/tests/test.sh b/tests/test.sh
index 650809f..de5783c 100755
--- a/tests/test.sh
+++ b/tests/test.sh
@@ -2405,6 +2405,29 @@ else
   echo "  Output: ${OUTPUT}"
 fi
 
+# ── TC-103: system locations are refused as output ───────────────────────────
+
+log_test "103" "System locations are refused as output"
+GUARD_OK=true
+for ARGS in \
+  "/usr/bin/tc103.key generate-key" \
+  "${ACCT_KEY} run --cert-output /usr/bin/tc103.pem ${SINGLE_DOMAIN}" \
+  "${ACCT_KEY} run --key-output /dev/tc103.key ${SINGLE_DOMAIN}" \
+  "${ACCT_KEY} run --challenge-dir /sys ${SINGLE_DOMAIN}" \
+  "${ACCT_KEY} download-cert https://localhost:14000/certZ/x --output /proc/tc103.pem"; do
+  # shellcheck disable=SC2086 # the words are separate arguments
+  GUARD_ERR=$(acme --account-key ${ARGS} 2>&1 || true)
+  if [[ "${GUARD_ERR}" != *"refusing to write to"* ]]; then
+    GUARD_OK=false
+    echo "  Not refused: ${ARGS}"
+  fi
+done
+if ${GUARD_OK}; then
+  pass "System locations refused"
+else
+  fail "103" "A system location was accepted as output"
+fi
+
 # ═════════════════════════════════════════════════════════════════════════════
 # Summary
 # ═════════════════════════════════════════════════════════════════════════════
~~~~

<!-- patch: G3-changelog -->
~~~~diff
diff --git a/CHANGELOG.md b/CHANGELOG.md
index 09ee1ff..af038d5 100644
--- a/CHANGELOG.md
+++ b/CHANGELOG.md
@@ -20,6 +20,11 @@ are documented only in git history and GitHub releases.
 - `run` checks that both output files can be written before it orders a
   certificate, and refuses `--key-output` paths that are a symlink or the
   account key.
+- On Linux, no command writes to system locations any more: kernel filesystems
+  such as `/proc` and `/sys`, `/dev` except `/dev/shm`, `/boot`, the system
+  `bin` and `sbin` directories, `/etc/passwd`, `/etc/group`, `/etc/shadow` and
+  `.ssh` directories. There is no override. `--cert-output /dev/stdout` is
+  refused too; use `--print-cert`.
 
 ### Fixed
 
~~~~

```sh
bash .git/pg.sh apply G3-docs
bash .git/pg.sh apply G3-changelog
bash -n tests/test.sh && bash tests/lint-output-safety.sh
```

**Expected:** `OK: tests/test.sh has 43 unsafe OUTPUT sites (frozen budget: 43)`.

Then the full check, with `281 passed; 0 failed`:

```sh
bash .git/pg.sh check
```

**Commit.**

```sh
git commit -q -m 'docs: describe the refused output locations; add TC-103' && git log --oneline -1
```

---

## Final check

**Step 1: the full suite against the Pebble test CA**, with both TLS providers. It needs Podman and the free ports 14000, 15000 and 8055, and takes about 10 minutes.

```bash
cargo build --locked --release
bash -c 'chmod +x tests/test.sh; bash tests/test-podman.sh --no-build' 2>&1 | grep -aE 'FAIL|Passed:|Failed:'
cargo build --locked --release --no-default-features --features tls-ring --target-dir target/ring
cp target/ring/release/acme-client-rs target/release/acme-client-rs
bash -c 'chmod +x tests/test.sh; bash tests/test-podman.sh --no-build' 2>&1 | grep -aE 'FAIL|Passed:|Failed:'
```

**Expected, twice:** `Passed: 142` and `Failed: 0`.

`chmod` changes the file mode of `tests/test.sh`. Do not commit that: run `git restore tests/test.sh`.

**Step 2: report** the 3 commits (`git log --oneline -3`), the two Pebble results, and everything you noticed but did not change. Then stop.

## For the maintainer

- **Behaviour change:** `--cert-output /dev/stdout` is refused when stdout is a terminal or a pipe. Anyone who relies on it needs `--print-cert`.
- **An existing setup** that writes to a refused place fails at the start of `run`, even if no renewal is due.
- **Checked as root** in Debian 13, Alpine 3.24, AlmaLinux 9 and BusyBox containers: about 20 refused and 14 allowed paths each, with `/proc` also mounted under another name. The code type-checks for both MIPS targets and for Windows.
- **Not checked:** the check running on real MIPS devices, the new tests in GitHub CI, and SELinux, `debugfs`, `tracefs`, `securityfs` and `bpf` mounts.
- **Left open on purpose:** any other file can still be overwritten by a wrong `--cert-output`, for example `/etc/nginx/nginx.conf`.
