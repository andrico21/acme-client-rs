//! Shell-hook invocation helpers.
//!
//! Two flavors:
//!   - [`run_hook`]: generic — caller supplies the env-var contract.
//!   - The `run_dns_hook_*` family: hard-codes the
//!     `ACME_DOMAIN` / `ACME_TXT_NAME` / `ACME_TXT_VALUE` / `ACME_ACTION`
//!     contract documented in README for DNS-01 challenge plumbing.
//!
//! Every hook runs under [`crate::defaults::hooks::HOOK_TIMEOUT`] and has
//! its ambient ACME secret env (account-key / EAB / new-key passwords)
//! stripped before spawn so user-supplied scripts never see credentials
//! they did not ask for.
//!
//! Cleanup variants come in two failure modes. See each fn's doc-comment
//! for when to pick which.

use std::path::Path;
use std::process;
use std::process::ExitStatus;
use tokio::process::Command;
use tokio::time::timeout;

use anyhow::{Context as _, Result, bail};

use crate::defaults::hooks::HOOK_TIMEOUT;
use crate::hook_check::{HookCheck, check_hook_path};
use crate::types::DnsName;

/// Env vars holding ACME-client secrets that MUST NOT be inherited by hook
/// subprocesses.
///
/// Documented hook env vars (`ACME_DOMAIN`, `ACME_TXT_*`,
/// `ACME_ACTION`, `ACME_CERT_PATH`, etc.) are set explicitly per call and
/// are unaffected.
const ACME_SECRET_ENV_VARS: &[&str] = &[
    "ACME_ACCOUNT_KEY_PASSWORD",
    "ACME_ACCOUNT_KEY_PASSWORD_FILE",
    "ACME_KEY_PASSWORD",
    "ACME_KEY_PASSWORD_FILE",
    "ACME_NEW_KEY_PASSWORD",
    "ACME_NEW_KEY_PASSWORD_FILE",
    "ACME_EAB_KID",
    "ACME_EAB_HMAC_KEY",
];

/// Removes the ACME secret env vars from `cmd` and sets `kill_on_drop(true)`.
///
/// `kill_on_drop` makes tokio kill the spawned hook process if the future or
/// child handle is dropped before it exits.
// W7: kill_on_drop ensures HOOK_TIMEOUT expiry or future cancellation reaps
// the child process; without it tokio drops the handle but leaves the OS
// process running until it self-exits or is reaped by init.
fn scrub_async(cmd: &mut Command) {
    for var in ACME_SECRET_ENV_VARS {
        let _: &mut Command = cmd.env_remove(var);
    }
    let _: &mut Command = cmd.kill_on_drop(true);
}

/// Strip ACME secret env vars from `cmd` in place.
fn scrub_secret_env(cmd: &mut process::Command) {
    for var in ACME_SECRET_ENV_VARS {
        let _: &mut process::Command = cmd.env_remove(var);
    }
}

/// W8: re-run the full `hook_check::check_hook_path` validation at the spawn
/// chokepoint, honoring --unsafe-hooks downgrade-to-warning semantics exactly
/// as preflight does.
///
/// Closes the meaningful validation→execution TOCTOU
/// window where an unprivileged user swaps the hook script between preflight
/// and spawn. The residual stat→exec race (documented in `hook_check.rs`) is
/// unclosable without fexecve, which would require unsafe — forbidden.
///
/// # Errors
///
/// On Unix, fails if [`check_hook_path`] cannot resolve or inspect `script` or
/// an ancestor directory, or if it reports violations — relative path, owner
/// other than the effective user or root, group/world-writable script, or a
/// foreign-owned or non-sticky group/world-writable ancestor — and
/// `unsafe_hooks` is `false`.
fn revalidate_hook(script: &Path, unsafe_hooks: bool) -> Result<()> {
    match check_hook_path(script)? {
        HookCheck::Ok => Ok(()),
        HookCheck::Violations(vs) => {
            if unsafe_hooks {
                for violation in &vs {
                    tracing::warn!("{violation}");
                }
                tracing::warn!(
                    "continuing with --unsafe-hooks; the above privilege-escalation \
                     risks are your responsibility to mitigate"
                );
                Ok(())
            } else {
                let joined = vs.join("\n  ");
                bail!(
                    "refusing to spawn hook with insecure permissions (SEC-13, \
                     re-validated at spawn). Fix permissions or pass --unsafe-hooks / \
                     ACME_UNSAFE_HOOKS=1 / [global] unsafe_hooks=true:\n  {joined}"
                );
            }
        }
    }
}

// W9: `new_async_hook_command` and `new_sync_hook_command` below are the
// only two places `{tokio::process, std::process}::Command::new` may appear
// for a hook script. `revalidate_hook`/`scrub_secret_env`/`scrub_async` are
// private to this module specifically so nothing outside it can call
// revalidation and construction as two separable steps — which is exactly
// how the fourth spawn site (the sync cleanup-drain path, fixed under W8)
// came to skip revalidation in the first place. A future fifth call site
// gets a Command from one of these two constructors or it doesn't compile.

/// Build a validated, scrubbed `tokio::process::Command` for an async hook
/// spawn. Fails before any process is created if `script` does not pass
/// [`revalidate_hook`].
///
/// # Errors
///
/// Fails under the same conditions as [`revalidate_hook`]: `check_hook_path`
/// cannot resolve or inspect `script` or an ancestor, or it reports
/// violations and `unsafe_hooks` is `false`.
fn new_async_hook_command(script: &Path, unsafe_hooks: bool) -> Result<Command> {
    revalidate_hook(script, unsafe_hooks)?;
    let mut cmd = Command::new(script);
    scrub_async(&mut cmd);
    Ok(cmd)
}

/// Build a validated, scrubbed command for the synchronous cleanup.
///
/// `cleanup::run_one` cannot use `tokio::process`, because it runs outside
/// the tokio runtime after Ctrl-C.
///
/// Fails before any process is created if `script`
/// does not pass [`revalidate_hook`].
///
/// # Errors
///
/// Fails under the same conditions as [`revalidate_hook`]: `check_hook_path`
/// cannot resolve or inspect `script` or an ancestor, or it reports
/// violations and `unsafe_hooks` is `false`.
pub(crate) fn new_sync_hook_command(script: &Path, unsafe_hooks: bool) -> Result<process::Command> {
    revalidate_hook(script, unsafe_hooks)?;
    let mut cmd = process::Command::new(script);
    scrub_secret_env(&mut cmd);
    Ok(cmd)
}

/// Runs `script` with extra environment variables and waits up to
/// [`HOOK_TIMEOUT`] (300 seconds) for it to exit.
///
/// Returns the exit status without checking whether it indicates success.
///
/// # Errors
///
/// Fails if [`new_async_hook_command`] rejects `script` (see
/// [`revalidate_hook`]), if spawning or waiting for the process fails, or if
/// it does not exit within `HOOK_TIMEOUT`.
// NOT cancel-safe: drop between spawn and exit-status leaves an orphaned
// child process. Callers must run to completion or kill the child.
async fn run_with_timeout(
    script: &Path,
    env_vars: &[(&str, &str)],
    label: &str,
    unsafe_hooks: bool,
) -> Result<ExitStatus> {
    let mut cmd = new_async_hook_command(script, unsafe_hooks)?;
    for &(key, val) in env_vars {
        let _: &mut Command = cmd.env(key, val);
    }
    timeout(HOOK_TIMEOUT, cmd.status())
        .await
        .with_context(|| {
            format!(
                "{label} {} timed out after {}s",
                script.display(),
                HOOK_TIMEOUT.as_secs()
            )
        })?
        .with_context(|| format!("failed to run {label}: {}", script.display()))
}

/// Runs a hook script with extra environment variables and requires exit
/// status zero.
///
/// # Errors
///
/// Fails under the same conditions as [`run_with_timeout`] — validation,
/// spawn/wait failure, or timeout — or if the hook does not exit successfully
/// (non-zero exit code or signal).
// NOT cancel-safe: drop between spawn and timeout-wrap leaves an orphaned
// child running until OS reaps it. Callers must run to completion.
pub(crate) async fn run_hook(
    script: &Path,
    env_vars: &[(&str, &str)],
    unsafe_hooks: bool,
) -> Result<()> {
    let status = run_with_timeout(script, env_vars, "hook", unsafe_hooks).await?;
    if !status.success() {
        anyhow::bail!("hook {} exited with {status}", script.display());
    }
    Ok(())
}

/// Invoke a DNS hook to create a DNS-01 challenge TXT record.
///
/// Wraps the standard `ACME_DOMAIN` / `ACME_TXT_NAME` / `ACME_TXT_VALUE` /
/// `ACME_ACTION=create` env contract documented in README. Returns an error
/// if the hook fails to spawn or exits non-zero — callers MUST treat that
/// as fatal because the upcoming validation will fail without the record.
///
/// # Errors
///
/// Fails if [`run_with_timeout`] fails — [`revalidate_hook`] rejects the
/// script or cannot validate it, spawning or waiting for the process fails, or
/// it does not exit within [`HOOK_TIMEOUT`] (300 seconds) — or if the hook
/// does not exit successfully (non-zero exit code or signal).
// NOT cancel-safe: dropping after spawn may leak DNS record if hook had
// already mutated remote state. Pair with run_dns_hook_cleanup_* on error.
pub(crate) async fn run_dns_hook_create(
    hook: &Path,
    domain: &DnsName,
    txt_name: &DnsName,
    txt_value: &str,
    unsafe_hooks: bool,
) -> Result<()> {
    let status = run_with_timeout(
        hook,
        &[
            ("ACME_DOMAIN", domain.as_str()),
            ("ACME_TXT_NAME", txt_name.as_str()),
            ("ACME_TXT_VALUE", txt_value),
            ("ACME_ACTION", "create"),
        ],
        "DNS hook",
        unsafe_hooks,
    )
    .await?;
    if !status.success() {
        anyhow::bail!("DNS hook (create) exited with {status}");
    }
    Ok(())
}

/// Invoke a DNS hook to delete a previously-created DNS-01 TXT record,
/// logging any failure as a warning.
///
/// Errors are intentionally non-fatal:
/// callers are usually already on an error path (challenge timed out,
/// validation failed) and a missing cleanup must not mask the original
/// failure cause.
// NOT cancel-safe: drop leaves orphaned child; cleanup may not complete and
// the DNS record may persist. Callers run this from error-recovery paths.
pub(crate) async fn run_dns_hook_cleanup_logged(
    hook: &Path,
    domain: &DnsName,
    txt_name: &DnsName,
    txt_value: &str,
    unsafe_hooks: bool,
) {
    let mut cmd = match new_async_hook_command(hook, unsafe_hooks) {
        Ok(cmd) => cmd,
        Err(error) => {
            tracing::warn!("DNS hook (cleanup) skipped: {error}");
            return;
        }
    };
    let _: &mut Command = cmd
        .env("ACME_DOMAIN", domain.as_str())
        .env("ACME_TXT_NAME", txt_name.as_str())
        .env("ACME_TXT_VALUE", txt_value)
        .env("ACME_ACTION", "cleanup");
    match timeout(HOOK_TIMEOUT, cmd.status()).await {
        Ok(Ok(status)) if !status.success() => {
            tracing::warn!("DNS hook (cleanup) exited with {status}");
        }
        Ok(Err(error)) => tracing::warn!("DNS hook (cleanup) failed: {error}"),
        Err(_) => tracing::warn!(
            "DNS hook (cleanup) timed out after {}s",
            HOOK_TIMEOUT.as_secs()
        ),
        Ok(_) => {}
    }
}

/// Best-effort DNS cleanup hook that does not log.
///
/// For parallel-DNS rollback paths, where a failure is followed by
/// `anyhow::bail!` anyway. Use [`run_dns_hook_cleanup_logged`] elsewhere.
// NOT cancel-safe: drop leaves orphaned child; DNS record may persist.
pub(crate) async fn run_dns_hook_cleanup_silent(
    hook: &Path,
    domain: &DnsName,
    txt_name: &DnsName,
    txt_value: &str,
    unsafe_hooks: bool,
) {
    let Ok(mut cmd) = new_async_hook_command(hook, unsafe_hooks) else {
        return;
    };
    let _: &mut Command = cmd
        .env("ACME_DOMAIN", domain.as_str())
        .env("ACME_TXT_NAME", txt_name.as_str())
        .env("ACME_TXT_VALUE", txt_value)
        .env("ACME_ACTION", "cleanup");
    let _unused = timeout(HOOK_TIMEOUT, cmd.status()).await;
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
    #![expect(clippy::panic, reason = "a test fails by panicking")]

    use super::*;
    use core::time::Duration;
    use std::fs::{self, Permissions};
    use std::os::unix::fs::PermissionsExt as _;

    #[tokio::test]
    async fn scrub_async_removes_secret_env_set_on_command() -> Result<()> {
        let tmp = tempfile::tempdir()?;
        let log = tmp.path().join("env.log");
        let script = tmp.path().join("scrub.sh");
        fs::write(
            &script,
            format!(
                "#!/bin/sh\nprintf 'kid=%s pw=%s hmac=%s safe=%s\\n' \"${{ACME_EAB_KID-}}\" \"${{ACME_ACCOUNT_KEY_PASSWORD-}}\" \"${{ACME_EAB_HMAC_KEY-}}\" \"${{ACME_DOMAIN-}}\" > {}\n",
                log.display()
            ),
        )?;
        fs::set_permissions(&script, Permissions::from_mode(0o755))?;

        let mut cmd = Command::new(&script);
        let _: &mut Command = cmd
            .env_clear()
            .env("PATH", "/usr/bin:/bin")
            .env("ACME_EAB_KID", "leaked-kid")
            .env("ACME_ACCOUNT_KEY_PASSWORD", "leaked-pw")
            .env("ACME_EAB_HMAC_KEY", "leaked-hmac")
            .env("ACME_DOMAIN", "example.com");

        scrub_async(&mut cmd);
        let status = cmd.status().await?;
        assert!(status.success());

        let observed = fs::read_to_string(&log)?;
        assert_eq!(observed.trim(), "kid= pw= hmac= safe=example.com");
        Ok(())
    }

    #[tokio::test]
    async fn run_hook_times_out_on_hung_script() -> Result<()> {
        let tmp = tempfile::tempdir()?;
        let script = tmp.path().join("hang.sh");
        fs::write(&script, "#!/bin/sh\nexec sleep 600\n")?;
        fs::set_permissions(&script, Permissions::from_mode(0o755))?;

        let mut cmd = Command::new(&script);
        let _: &mut Command = cmd.kill_on_drop(true);
        scrub_async(&mut cmd);

        let mut child = cmd.spawn()?;
        let res = timeout(Duration::from_millis(150), child.wait()).await;
        assert!(res.is_err(), "hung script should not finish within 150ms");

        child.kill().await?;
        let _unused = child.wait().await;
        Ok(())
    }

    // W8: hook passes preflight validation (0o755), then an attacker chmod's
    // it world-writable before spawn. The spawn-time re-validation must catch
    // this and refuse to execute in default mode.
    #[tokio::test]
    async fn w8_revalidation_rejects_post_preflight_chmod_in_default_mode() -> Result<()> {
        let tmp = tempfile::tempdir()?;
        fs::set_permissions(tmp.path(), Permissions::from_mode(0o755))?;
        let hook = tmp.path().join("hook.sh");
        fs::write(&hook, "#!/bin/sh\nexit 0\n")?;
        fs::set_permissions(&hook, Permissions::from_mode(0o755))?;

        match check_hook_path(&hook)? {
            HookCheck::Ok => {}
            HookCheck::Violations(vs) => {
                panic!("expected hook to pass preflight, got violations: {vs:?}")
            }
        }

        fs::set_permissions(&hook, Permissions::from_mode(0o777))?;

        let Err(err) = run_hook(&hook, &[], false).await else {
            panic!("expected hook spawn to be refused in default mode");
        };
        let msg = format!("{err:#}");
        assert!(
            msg.contains("refusing to spawn hook with insecure permissions"),
            "unexpected error message: {msg}",
        );
        Ok(())
    }

    // W8 --unsafe-hooks downgrade: same swap, but unsafe_hooks=true must
    // warn and still execute the hook (preserving the documented opt-out).
    #[tokio::test]
    async fn w8_revalidation_warns_and_proceeds_in_unsafe_mode() -> Result<()> {
        let tmp = tempfile::tempdir()?;
        fs::set_permissions(tmp.path(), Permissions::from_mode(0o755))?;
        let log = tmp.path().join("ran.log");
        let hook = tmp.path().join("hook.sh");
        fs::write(
            &hook,
            format!("#!/bin/sh\necho ran > {}\nexit 0\n", log.display()),
        )?;
        fs::set_permissions(&hook, Permissions::from_mode(0o755))?;

        fs::set_permissions(&hook, Permissions::from_mode(0o777))?;

        run_hook(&hook, &[], true).await?;
        assert!(log.exists(), "hook must execute under --unsafe-hooks");
        Ok(())
    }
}
