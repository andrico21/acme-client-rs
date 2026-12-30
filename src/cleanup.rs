//! SIGINT-safe cleanup registry for in-flight ACME challenges.
//!
//! Issuance commands (`run`, `pre-authorize`) may create
//! transient resources — HTTP-01 challenge files on disk, DNS-01 / dns-persist-01
//! TXT records at the provider via `--dns-hook`, and a local HTTP-01 server
//! task. The happy-path and error-path code already cleans these up, but a
//! `SIGINT` (Ctrl-C) bypasses every `?` and Drop is not guaranteed for in-flight
//! tokio futures.
//!
//! This module provides a process-wide registry that callers populate as they
//! create cleanup-needing state. A SIGINT watcher spawned in `main()` drains
//! the registry synchronously before exiting with code 130, so DNS records and
//! challenge files are not silently leaked when an operator aborts an issuance.
//!
//! Actions are idempotent: rerunning a cleanup on an already-cleaned resource
//! is a no-op (file removal, DNS hook cleanup on a missing record).
//! [`CleanupRegistry::register`] returns a [`CleanupHandle`]; once the
//! happy-path code has finished cleaning a resource it calls
//! [`CleanupHandle::complete`] to de-register that action, so a later SIGINT
//! does not re-invoke a hook for a record that was already torn down. A handle
//! dropped *without* `complete` leaves its action registered, so an early
//! cancel still cleans up — de-registration is opt-in and failure-safe.

use crate::fs_secure;
use crate::handlers::hooks;
use alloc::sync::Arc;
use anyhow::{Context as _, bail, ensure};
use core::mem;
use core::time::Duration;
use std::path::PathBuf;
use std::process::Command;
use std::sync::Mutex;
use std::sync::MutexGuard;
use std::thread;
use std::time::Instant;
use tokio::task::AbortHandle;

use crate::challenge;
use crate::defaults;
use crate::types::DnsName;

/// One unit of work the SIGINT handler will run before exit.
pub(crate) enum CleanupAction {
    /// A file written for an HTTP-01 challenge that should be removed.
    HttpChallengeFile(PathBuf),
    /// A DNS TXT record created by a hook that should be removed via that hook.
    DnsRecord {
        /// Path to the DNS hook script that created the record.
        hook: PathBuf,
        /// Domain the challenge is for, passed to the hook as `ACME_DOMAIN`.
        domain: DnsName,
        /// Name of the TXT record, passed to the hook as `ACME_TXT_NAME`.
        txt_name: DnsName,
        /// Value of the TXT record, passed to the hook as `ACME_TXT_VALUE`.
        txt_value: String,
    },
    /// A local HTTP-01 server task to abort.
    ServerTask(AbortHandle),
    /// The new private key under its temporary name, before its CSR is sent.
    TempFile(PathBuf),
    /// Nothing to clean up, but the user must be told this before the exit.
    Notice(String),
}

/// Mutex-protected registry state shared by all clones of a [`CleanupRegistry`].
#[derive(Default)]
struct Inner {
    /// Next action id, wrapping on overflow.
    next_id: u64,
    /// Registered actions paired with their ids, in registration order.
    actions: Vec<(u64, CleanupAction)>,
}

/// Shared registry of cleanup actions, drained on SIGINT or a top-level error exit.
///
/// Clones share the same underlying state.
#[derive(Clone, Default)]
pub(crate) struct CleanupRegistry {
    /// Shared state; poisoned mutexes are recovered in `lock_recover`.
    inner: Arc<Mutex<Inner>>,
}

/// De-registration token returned by [`CleanupRegistry::register`].
///
/// Dropping it without calling [`complete`](CleanupHandle::complete) keeps the
/// action registered so an early SIGINT still cleans up.
#[must_use = "hold the handle until cleanup is done, then call complete()"]
pub(crate) struct CleanupHandle {
    /// Registry the action was registered in.
    registry: CleanupRegistry,
    /// Id of the registered action, used to remove it in `complete`.
    id: u64,
}

impl CleanupHandle {
    /// De-register this action: the happy path already cleaned the resource, so
    /// a later SIGINT must not re-run the hook. Consuming `self` makes
    /// double-complete a compile error and prevents `let _ = register(...)`
    /// misuse from silently dropping the handle without firing cleanup.
    pub(crate) fn complete(self) {
        let mut guard = self.registry.lock_recover();
        guard.actions.retain(|(id, _)| *id != self.id);
    }

    /// Replace the registered action. Returns `false` if there is nothing to
    /// replace, because the cleanup has already started.
    #[must_use = "the old action may have been executed"]
    pub(crate) fn replace(&self, action: CleanupAction) -> bool {
        let mut guard = self.registry.lock_recover();
        let registered = guard.actions.iter_mut().find(|(id, _)| *id == self.id);
        let replaced = registered.map(|entry| entry.1 = action).is_some();
        drop(guard);
        replaced
    }
}

impl CleanupRegistry {
    /// Create an empty registry. Equivalent to [`Default::default`]; provided
    /// for API-guideline conformance (C-COMMON-TRAITS).
    #[must_use]
    pub(crate) fn new() -> Self {
        Self::default()
    }

    /// Lock the registry, recovering the guard if a previous holder panicked.
    /// A poisoned mutex must not silently disable all cleanup.
    fn lock_recover(&self) -> MutexGuard<'_, Inner> {
        match self.inner.lock() {
            Ok(guard) => guard,
            Err(poisoned) => {
                tracing::warn!(
                    "cleanup registry mutex poisoned; recovering to drain pending actions"
                );
                poisoned.into_inner()
            }
        }
    }

    /// Adds `action` to the registry and returns a [`CleanupHandle`] whose
    /// [`complete`](CleanupHandle::complete) method removes it.
    ///
    /// # Panics
    ///
    /// Never panics: a poisoned mutex is recovered.
    pub(crate) fn register(&self, action: CleanupAction) -> CleanupHandle {
        let id = {
            let mut guard = self.lock_recover();
            let id = guard.next_id;
            guard.next_id = guard.next_id.wrapping_add(1);
            guard.actions.push((id, action));
            id
        };
        CleanupHandle {
            registry: self.clone(),
            id,
        }
    }

    /// Number of actions still awaiting cleanup. A [`CleanupAction::Notice`]
    /// is none.
    #[must_use]
    pub(crate) fn pending_count(&self) -> usize {
        self.lock_recover()
            .actions
            .iter()
            .filter(|(_, action)| !matches!(action, CleanupAction::Notice(_)))
            .count()
    }

    /// Synchronously execute every registered action. Failures are logged and
    /// do not stop the remaining actions — cleanup is best-effort by design
    /// (the original record may already be gone, the hook may exit non-zero,
    /// etc.).
    ///
    /// `unsafe_hooks` mirrors the CLI/config flag of the same name and is
    /// threaded through rather than stored on [`CleanupAction`]: it is
    /// process-global policy, not per-record state, and the drain runs
    /// outside the tokio runtime after Ctrl-C.
    pub(crate) fn run_all_sync(&self, unsafe_hooks: bool) {
        let actions = {
            let mut guard = self.lock_recover();
            mem::take(&mut guard.actions)
        };
        for (_, action) in actions {
            run_one(&action, unsafe_hooks);
        }
    }
}

/// Executes one cleanup action synchronously, logging errors rather than
/// returning them.
///
/// File-removal, hook-validation, spawn, wait, timeout, and non-zero-exit
/// failures are logged. A failing DNS cleanup hook warning names the TXT record
/// that may still exist.
///
/// `unsafe_hooks` is passed to [`hooks::new_sync_hook_command`] for DNS record cleanup.
fn run_one(action: &CleanupAction, unsafe_hooks: bool) {
    match action {
        CleanupAction::HttpChallengeFile(path) => {
            challenge::http01::cleanup_challenge_file(path);
        }
        CleanupAction::DnsRecord {
            hook,
            domain,
            txt_name,
            txt_value,
        } => {
            // W9: every hook spawn is built via a constructor in
            // handlers::hooks that revalidates and scrubs before returning a
            // Command — raw Command::new(hook) cannot be written here.
            let mut cmd = match hooks::new_sync_hook_command(hook, unsafe_hooks) {
                Ok(cmd) => cmd,
                Err(error) => {
                    tracing::warn!(
                        "DNS cleanup hook {} skipped for {}: {error}. The record {} was NOT removed \
                         and must be deleted manually at your DNS provider.",
                        hook.display(),
                        domain.as_str(),
                        txt_name.as_str(),
                    );
                    return;
                }
            };
            let _: &mut Command = cmd
                .env("ACME_DOMAIN", domain.as_str())
                .env("ACME_TXT_NAME", txt_name.as_str())
                .env("ACME_TXT_VALUE", txt_value)
                .env("ACME_ACTION", "cleanup");
            if let Err(error) = run_hook_bounded(&mut cmd, defaults::hooks::HOOK_TIMEOUT) {
                tracing::warn!(
                    "DNS cleanup hook {} failed for {}: {error:#}. The record {} with value {} \
                     may still exist; check it at your DNS provider and delete it if it does.",
                    hook.display(),
                    domain.as_str(),
                    txt_name.as_str(),
                    txt_value,
                );
            }
        }
        CleanupAction::ServerTask(handle) => {
            handle.abort();
        }
        CleanupAction::TempFile(path) => fs_secure::remove_temp_file(path),
        CleanupAction::Notice(text) => tracing::warn!("{text}"),
    }
}

/// Spawn `cmd` and wait at most `timeout` for it to exit.
///
/// If the deadline passes, kill the child and reap it. Synchronous by design:
/// it runs from the registry drain, which happens either outside the runtime
/// after a Ctrl-C or on a runtime thread from the top-level error path. In the
/// latter case it blocks that thread for the duration of the hook, which is
/// acceptable at process exit.
///
/// # Errors
///
/// Fails if the hook cannot be started, waiting for it fails, it exits with a
/// non-success status, or it does not exit within `timeout`.
fn run_hook_bounded(cmd: &mut Command, timeout: Duration) -> anyhow::Result<()> {
    let mut child = cmd.spawn().context("failed to start cleanup hook")?;
    let started = Instant::now();
    loop {
        let Some(status) = child
            .try_wait()
            .context("failed to wait for cleanup hook")?
        else {
            if started.elapsed() >= timeout {
                drop(child.kill());
                drop(child.wait());
                bail!("cleanup hook timed out after {timeout:?}");
            }
            thread::sleep(Duration::from_millis(100));
            continue;
        };
        ensure!(status.success(), "cleanup hook exited with {status}");
        return Ok(());
    }
}

#[cfg(test)]
mod tests {
    #![expect(
        clippy::missing_errors_doc,
        clippy::missing_panics_doc,
        clippy::panic_in_result_fn,
        reason = "a test fails by panicking and has no published docs"
    )]
    #![expect(
        clippy::expect_used,
        clippy::panic,
        reason = "a test fails by panicking"
    )]

    use super::*;
    #[cfg(target_os = "linux")]
    use crate::test_support::CapturedLog;
    #[cfg(unix)]
    use crate::test_support::{hook_dir, write_hook};
    use core::panic::AssertUnwindSafe;
    use std::fs;
    use std::fs::File;
    use std::io::Write as _;
    use std::panic::catch_unwind;
    #[cfg(target_os = "linux")]
    use tracing::subscriber;

    #[test]
    fn run_all_sync_removes_http_challenge_file() -> anyhow::Result<()> {
        let tmp = tempfile::tempdir()?;
        let path = tmp.path().join("token");
        let mut file = File::create(&path)?;
        file.write_all(b"x")?;
        assert!(path.exists());

        let reg = CleanupRegistry::new();
        let _handle = reg.register(CleanupAction::HttpChallengeFile(path.clone()));
        reg.run_all_sync(false);
        assert!(!path.exists(), "challenge file should be cleaned");
        Ok(())
    }

    /// A key whose CSR is going to be sent must not be deleted any more, and the
    /// CSR of a deleted key must not be sent.
    #[test]
    fn replaced_action_is_not_executed_unless_the_cleanup_was_faster() -> anyhow::Result<()> {
        let tmp = tempfile::tempdir()?;
        let path = tmp.path().join("key");
        let reg = CleanupRegistry::new();
        for faster in [false, true] {
            fs::write(&path, "key")?;
            let handle = reg.register(CleanupAction::TempFile(path.clone()));
            assert_eq!(reg.pending_count(), 1);
            if faster {
                reg.run_all_sync(false);
            }
            let replaced = handle.replace(CleanupAction::Notice("kept".to_owned()));
            assert_eq!(replaced, !faster);
            assert_eq!(reg.pending_count(), 0, "a notice is no cleanup");
            reg.run_all_sync(false);
            assert_eq!(path.exists(), !faster);
        }
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn run_all_sync_invokes_dns_hook_with_cleanup_action() -> anyhow::Result<()> {
        let tmp = hook_dir()?;
        let log = tmp.path().join("hook.log");
        let hook = tmp.path().join("hook.sh");
        write_hook(
            &hook,
            &format!(
                "#!/bin/sh\necho \"$ACME_ACTION:$ACME_DOMAIN:$ACME_TXT_NAME\" >> {}\n",
                log.display()
            ),
        )?;

        let reg = CleanupRegistry::new();
        let _handle = reg.register(CleanupAction::DnsRecord {
            hook,
            domain: DnsName::parse("example.com")?,
            txt_name: DnsName::parse_record_name("_acme-challenge.example.com")?,
            txt_value: "abc123".into(),
        });
        reg.run_all_sync(false);

        let contents = fs::read_to_string(&log)?;
        assert_eq!(
            contents.trim(),
            "cleanup:example.com:_acme-challenge.example.com"
        );
        Ok(())
    }

    // W1: hook passes preflight/registration-time validation (0o755), then an
    // attacker chmod's it world-writable before the SIGINT/error-path drain
    // runs run_one. Revalidation at the spawn chokepoint (hooks.rs:W8) must
    // catch this and refuse to execute in default mode, leaving the DNS
    // record in place rather than running an attacker-substitutable script.
    #[cfg(unix)]
    #[test]
    fn run_one_refuses_hook_made_world_writable_after_registration() -> anyhow::Result<()> {
        use std::os::unix::fs::PermissionsExt as _;

        let tmp = hook_dir()?;
        let log = tmp.path().join("hook.log");
        let hook = tmp.path().join("hook.sh");
        write_hook(
            &hook,
            &format!("#!/bin/sh\necho ran >> {}\n", log.display()),
        )?;

        let reg = CleanupRegistry::new();
        let _handle = reg.register(CleanupAction::DnsRecord {
            hook: hook.clone(),
            domain: DnsName::parse("example.com")?,
            txt_name: DnsName::parse_record_name("_acme-challenge.example.com")?,
            txt_value: "abc123".into(),
        });

        // Registered while safe; attacker swaps permissions before the drain.
        fs::set_permissions(&hook, fs::Permissions::from_mode(0o777))?;
        reg.run_all_sync(false);

        assert!(
            !log.exists(),
            "world-writable hook must be refused, not executed"
        );
        Ok(())
    }

    // W1 --unsafe-hooks downgrade: same swap, but unsafe_hooks=true must warn
    // and still execute the hook, preserving the documented opt-out.
    #[cfg(unix)]
    #[test]
    fn run_one_runs_world_writable_hook_under_unsafe_hooks() -> anyhow::Result<()> {
        use std::os::unix::fs::PermissionsExt as _;

        let tmp = hook_dir()?;
        let log = tmp.path().join("hook.log");
        let hook = tmp.path().join("hook.sh");
        write_hook(
            &hook,
            &format!("#!/bin/sh\necho ran >> {}\n", log.display()),
        )?;

        let reg = CleanupRegistry::new();
        let _handle = reg.register(CleanupAction::DnsRecord {
            hook: hook.clone(),
            domain: DnsName::parse("example.com")?,
            txt_name: DnsName::parse_record_name("_acme-challenge.example.com")?,
            txt_value: "abc123".into(),
        });

        fs::set_permissions(&hook, fs::Permissions::from_mode(0o777))?;
        reg.run_all_sync(true);

        assert!(log.exists(), "hook must still run under --unsafe-hooks");
        Ok(())
    }

    #[test]
    fn run_all_sync_drains_registry() -> anyhow::Result<()> {
        let reg = CleanupRegistry::new();
        let tmp = tempfile::tempdir()?;
        let path = tmp.path().join("token");
        fs::write(&path, "x")?;
        let _handle = reg.register(CleanupAction::HttpChallengeFile(path));
        reg.run_all_sync(false);
        // Second drain should be a no-op even though file no longer exists.
        reg.run_all_sync(false);
        Ok(())
    }

    #[test]
    fn l9_complete_removes_action() -> anyhow::Result<()> {
        let tmp = tempfile::tempdir()?;
        let completed = tmp.path().join("completed");
        let pending = tmp.path().join("pending");
        fs::write(&completed, "x")?;
        fs::write(&pending, "x")?;

        let reg = CleanupRegistry::new();
        let completed_handle = reg.register(CleanupAction::HttpChallengeFile(completed.clone()));
        let _pending_handle = reg.register(CleanupAction::HttpChallengeFile(pending.clone()));
        completed_handle.complete();
        reg.run_all_sync(false);

        assert!(
            completed.exists(),
            "completed action must not run on SIGINT"
        );
        assert!(!pending.exists(), "pending action must still run");
        Ok(())
    }

    #[test]
    fn l9_poisoned_lock_still_drains() -> anyhow::Result<()> {
        let tmp = tempfile::tempdir()?;
        let path = tmp.path().join("token");
        fs::write(&path, "x")?;

        let reg = CleanupRegistry::new();
        let poisoner = reg.clone();
        let _unused = catch_unwind(AssertUnwindSafe(|| {
            let _guard = poisoner.inner.lock().expect("lock");
            panic!("poison the mutex");
        }));
        assert!(reg.inner.is_poisoned(), "mutex should be poisoned");

        let _handle = reg.register(CleanupAction::HttpChallengeFile(path.clone()));
        reg.run_all_sync(false);
        assert!(!path.exists(), "poisoned registry must still drain");
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn c3_run_hook_bounded_kills_hung_hook() {
        let start = Instant::now();
        let mut cmd = Command::new("sleep");
        let _: &mut Command = cmd.arg("60");
        let err = run_hook_bounded(&mut cmd, Duration::from_secs(1))
            .expect_err("a hung hook must be an error");
        assert!(format!("{err:#}").contains("timed out"), "{err:#}");
        let elapsed = start.elapsed();
        assert!(
            elapsed < Duration::from_secs(5),
            "hung hook must be killed at the deadline, took {elapsed:?}"
        );
    }

    #[cfg(unix)]
    #[test]
    fn run_hook_bounded_reports_a_failing_hook() {
        let err = run_hook_bounded(&mut Command::new("false"), Duration::from_secs(5))
            .expect_err("a non-zero exit must be an error");
        assert!(format!("{err:#}").contains("exit status: 1"), "{err:#}");
    }

    #[cfg(unix)]
    #[test]
    fn run_hook_bounded_accepts_a_successful_hook() -> anyhow::Result<()> {
        run_hook_bounded(&mut Command::new("true"), Duration::from_secs(5))
    }

    /// The record name alone is ambiguous: `example.com` and `*.example.com`
    /// share it, so the warning must show the value too.
    #[cfg(target_os = "linux")]
    #[test]
    fn failing_cleanup_hook_names_the_record_once() -> anyhow::Result<()> {
        let registry = CleanupRegistry::new();
        let _handle = registry.register(CleanupAction::DnsRecord {
            hook: PathBuf::from("/bin/false"),
            domain: DnsName::parse("example.com")?,
            txt_name: DnsName::parse_record_name("_acme-challenge.example.com")?,
            txt_value: "the-txt-value".to_owned(),
        });
        let log = CapturedLog::default();
        subscriber::with_default(log.subscriber(), || registry.run_all_sync(true));
        let warnings = log.lines_with("exit status: 1")?;
        assert_eq!(warnings.len(), 1, "{warnings:?}");
        let warning = warnings.first().expect("one warning");
        assert!(warning.contains("_acme-challenge.example.com"), "{warning}");
        assert!(warning.contains("the-txt-value"), "{warning}");
        Ok(())
    }
}
