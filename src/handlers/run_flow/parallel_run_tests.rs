//! Two runs for the same files at the same time.
#![expect(
    clippy::missing_errors_doc,
    clippy::missing_panics_doc,
    clippy::panic_in_result_fn,
    reason = "a test fails by panicking and has no published docs"
)]

use core::time::Duration;
use std::fs;
use std::path::PathBuf;

use anyhow::{Result, bail};
use tokio::time::sleep;

use super::flow_tests::{Flow, error_of, is_pair, new_pair};
use super::key_file::KeyFile;
use super::key_safety_tests::assert_ca_not_contacted;
use super::{RunContext, claim, key_backup, run_lock};
use crate::cleanup::CleanupRegistry;
use crate::cli::Commands;
use crate::test_support::write_hook;
use crate::types::ChallengeType;

/// A hook that stops a run until the test lets it go on.
struct Pause {
    script: PathBuf,
    reached: PathBuf,
    go: PathBuf,
}

impl Pause {
    fn new(flow: &Flow) -> Result<Self> {
        let pause = Self {
            script: flow.path("pause.sh"),
            reached: flow.path("reached"),
            go: flow.path("go"),
        };
        write_hook(
            &pause.script,
            &format!(
                "#!/bin/sh\n[ \"$ACME_ACTION\" = cleanup ] && exit 0\n: > '{}'\nn=0\n\
                 while [ ! -e '{}' ] && [ $n -lt 600 ]; do sleep 0.05; n=$((n+1)); done\n",
                pause.reached.display(),
                pause.go.display()
            ),
        )?;
        Ok(pause)
    }

    /// Wait until the run has started the hook.
    ///
    /// # Errors
    ///
    /// Fails if the hook was not started within 30 s.
    async fn wait_until_reached(&self) -> Result<()> {
        for _ in 0_u32..600 {
            if self.reached.exists() {
                return Ok(());
            }
            sleep(Duration::from_millis(50)).await;
        }
        bail!("the hook was not reached within 30 s")
    }
}

/// Run `second` while a `run` that writes `cert` waits for its DNS hook, which
/// is after it placed its order. Returns the results of both.
async fn overlap(
    flow: &Flow,
    cert: &str,
    extra: &[&str],
    second: impl Future<Output = Result<()>>,
) -> Result<(Result<()>, Result<()>)> {
    let pause = Pause::new(flow)?;
    let hook = pause.script.display().to_string();
    let args = [&["--challenge-type", "dns-01", "--dns-hook", &hook], extra].concat();
    let (cert_path, key_path) = (flow.path(cert), flow.path("key.pem"));
    let (first, other) = tokio::join!(flow.run_to(&cert_path, &key_path, &args), async {
        pause.wait_until_reached().await?;
        let result = second.await;
        fs::write(&pause.go, "")?;
        anyhow::Ok(result)
    });
    Ok((first, other?))
}

#[tokio::test]
async fn second_run_stops_before_it_orders_a_certificate() -> Result<()> {
    for has_old_pair in [false, true] {
        for extra in [vec![], vec!["--force"]] {
            let flow = Flow::with_challenge().await?;
            if has_old_pair {
                drop(flow.write_old_pair()?);
            }
            let (first, second) =
                Box::pin(overlap(&flow, "cert.pem", &[], flow.run(&extra))).await?;
            let err = error_of(second);
            assert!(err.contains("another run"), "{err}");
            assert_eq!(flow.orders()?.len(), 1, "only the first run may order");
            first?;
            assert!(flow.has_pair()?, "the certificate must fit the key");
        }
    }
    Ok(())
}

#[tokio::test]
async fn finalize_stops_while_a_run_uses_the_same_key_file() -> Result<()> {
    let flow = Flow::with_challenge().await?;
    let url = flow.url("/finalize/1");
    let key = flow.path("key.pem").display().to_string();
    let args = [
        "finalize",
        "--finalize-url",
        &url,
        "--key-output",
        &key,
        "example.com",
    ];
    let (first, second) = Box::pin(overlap(&flow, "cert.pem", &[], async {
        let result = flow.command(&args).await;
        assert!(!flow.path("key.pem").exists(), "no key may be written");
        result
    }))
    .await?;
    let err = error_of(second);
    assert!(err.contains("another run"), "{err}");
    first?;
    assert_eq!(flow.payloads("/finalize/1")?.len(), 1);
    assert!(flow.has_pair()?, "the certificate must fit the key");
    Ok(())
}

/// One key for several certificates, for example because it is pinned. The key
/// file is not replaced, so the runs do not disturb each other.
#[tokio::test]
async fn runs_that_reuse_the_same_key_do_not_stop_each_other() -> Result<()> {
    let flow = Flow::with_challenge().await?;
    let (_, key) = flow.write_old_pair()?;
    let key_path = flow.path("key.pem");
    let key_arg = key_path.display().to_string();
    let reuse = ["--reuse-key", key_arg.as_str()];
    let other_cert = flow.path("other.pem");
    let second = flow.run_to(&other_cert, &key_path, &reuse);
    let (first, other) = Box::pin(overlap(&flow, "cert.pem", &reuse, second)).await?;
    first?;
    other?;
    assert_eq!(flow.read("key.pem")?, key);
    assert!(is_pair(&flow.read("cert.pem")?, &key)?, "first pair");
    assert!(is_pair(&flow.read("other.pem")?, &key)?, "second pair");
    Ok(())
}

/// Repairing can replace the key, so nobody else may use it meanwhile.
#[tokio::test]
async fn run_that_reuses_a_key_with_a_backup_does_not_share_the_lock() -> Result<()> {
    let flow = Flow::with_challenge().await?;
    let (_, old_key) = flow.write_old_pair()?;
    let key_path = flow.path("key.pem");
    fs::rename(&key_path, key_backup::path_for(&key_path))?;
    fs::write(&key_path, new_pair()?.1)?;
    let key_arg = key_path.display().to_string();
    let reuse = ["--reuse-key", key_arg.as_str()];
    let other_cert = flow.path("other.pem");
    let second = flow.run_to(&other_cert, &key_path, &reuse);
    let (first, other) = Box::pin(overlap(&flow, "cert.pem", &reuse, second)).await?;
    let err = error_of(other);
    assert!(err.contains("another run is already"), "{err}");
    first?;
    assert_eq!(flow.read("key.pem")?, old_key, "restored");
    assert!(flow.has_pair()?, "the certificate must fit the key");
    Ok(())
}

/// The same certificate file, or a key file that one of them replaces.
#[tokio::test]
async fn run_that_reuses_a_key_still_stops_for_a_conflict() -> Result<()> {
    for (first_reuses, second_reuses) in [(true, true), (true, false), (false, true)] {
        let flow = Flow::with_challenge().await?;
        let (_, key) = flow.write_old_pair()?;
        let key_path = flow.path("key.pem");
        let key_arg = key_path.display().to_string();
        let options = |reuses: bool| {
            if reuses {
                vec!["--reuse-key", key_arg.as_str()]
            } else {
                vec!["--force"]
            }
        };
        // With another certificate file, only the key file is shared.
        let second_cert = if first_reuses && second_reuses {
            flow.path("cert.pem")
        } else {
            flow.path("other.pem")
        };
        let extra = options(second_reuses);
        let second = flow.run_to(&second_cert, &key_path, &extra);
        let first_extra = options(first_reuses);
        let (first, other) = Box::pin(overlap(&flow, "cert.pem", &first_extra, second)).await?;
        let err = error_of(other);
        assert!(err.contains("another run is already"), "{err}");
        first?;
        assert_eq!(flow.orders()?.len(), 1, "only the first run may order");
        assert!(flow.has_pair()?, "the certificate must fit the key");
        assert_eq!(flow.read("key.pem")? == key, first_reuses);
    }
    Ok(())
}

/// The other run is between the two files, so the key does not belong to the
/// certificate and there is a backup.
#[tokio::test]
async fn run_that_is_not_due_does_not_need_the_lock() -> Result<()> {
    let flow = Flow::new().await?;
    let (old_cert, old_key) = flow.write_old_pair()?;
    let (_, new_key) = new_pair()?;
    let backup = key_backup::path_for(&flow.path("key.pem"));
    let lock = run_lock::acquire(&flow.path("key.pem")).await?;
    flow.run(&["--days", "30"]).await?;

    fs::rename(flow.path("key.pem"), &backup)?;
    fs::write(flow.path("key.pem"), &new_key)?;
    for extra in [vec!["--days", "30"], vec!["--days", "30", "--force"]] {
        flow.run(&extra).await?;
        assert_eq!(flow.read("cert.pem")?, old_cert);
        assert_eq!(flow.read("key.pem")?, new_key);
        assert_eq!(fs::read_to_string(&backup)?, old_key);
    }
    drop(lock);
    assert_ca_not_contacted(&flow)
}

/// Look at the files, let another run finish as `other_run` does, and then take
/// the lock and decide. Returns what this run may do with the key file, or
/// `None` if no renewal is due.
async fn decide_after(
    flow: &Flow,
    extra: &[&str],
    other_run: impl FnOnce(&Flow) -> Result<()>,
) -> Result<Option<KeyFile>> {
    let cert = flow.path("cert.pem").display().to_string();
    let key = flow.path("key.pem").display().to_string();
    let args = [
        &["run", "--cert-output", &cert, "--key-output", &key],
        extra,
        &["example.com"],
    ]
    .concat();
    let cli = flow.cli(&args)?;
    let Commands::Run(run_args) = &cli.command else {
        anyhow::bail!("not a `run` command");
    };
    let registry = CleanupRegistry::new();
    let challenge = ChallengeType::parse_strict(&run_args.challenge_type)?;
    let mut ctx = RunContext::build(&cli, run_args, challenge, &registry)?;

    let look = claim::look(&cli, run_args).await?;
    other_run(flow)?;
    let claimed = claim::decide(&mut ctx, run_args, look).await?;
    if let Some(held) = &claimed {
        assert!(
            run_lock::try_acquire(&flow.path("key.pem"))
                .await?
                .is_none(),
            "this run holds the lock: {:?}",
            held.lock
        );
    }
    Ok(claimed.map(|held| held.key_file))
}

fn save_new_pair(flow: &Flow) -> Result<()> {
    flow.write_old_pair().map(drop)
}

/// The mock's renewal window is always open, and `leaf_for` makes certificates
/// for 60 days.
#[tokio::test]
async fn run_decides_again_if_another_run_has_just_renewed() -> Result<()> {
    let flow = Flow::new().await?;
    // A first issuance: there is nothing yet when this run looks.
    let first = decide_after(&flow, &["--days", "30"], save_new_pair).await?;
    assert_eq!(first, None, "the new certificate is not due");
    // Without `--days` every run issues a certificate, but this one is a
    // renewal now, and must not fail because the key file exists.
    fs::remove_file(flow.path("cert.pem"))?;
    fs::remove_file(flow.path("key.pem"))?;
    let second = decide_after(&flow, &[], save_new_pair).await?;
    assert_eq!(second, Some(KeyFile::Replace));
    Ok(())
}

/// The certificate is replaced by one that is not due, with and without a
/// change to the decision about the key.
#[tokio::test]
async fn renewal_is_skipped_if_another_run_has_just_renewed() -> Result<()> {
    for extra in [vec![], vec!["--force"]] {
        let flow = Flow::new().await?;
        // Empty is due, and `--force` allows replacing the key.
        fs::write(flow.path("cert.pem"), "")?;
        let args = [&["--days", "30"], extra.as_slice()].concat();
        assert_eq!(decide_after(&flow, &args, save_new_pair).await?, None);
    }
    Ok(())
}

#[tokio::test]
async fn unchanged_files_are_not_checked_twice() -> Result<()> {
    let flow = Flow::new().await?;
    drop(flow.write_old_pair()?);
    let decision = decide_after(&flow, &["--ari"], |_| Ok(())).await?;
    assert_eq!(decision, Some(KeyFile::Replace));
    let asked = flow
        .requested_paths()?
        .iter()
        .filter(|path| path.starts_with("/renewal-info"))
        .count();
    assert_eq!(asked, 1, "one answer of the CA is enough");
    Ok(())
}

/// The other run replaced the key only, and was killed.
#[tokio::test]
async fn files_of_a_run_that_was_just_killed_are_repaired() -> Result<()> {
    let flow = Flow::new().await?;
    let (_, old_key) = flow.write_old_pair()?;
    let decision = decide_after(&flow, &["--days", "9999"], |state| {
        let key = state.path("key.pem");
        fs::rename(&key, key_backup::path_for(&key))?;
        fs::write(&key, new_pair()?.1)?;
        Ok(())
    })
    .await?;
    assert_eq!(decision, Some(KeyFile::Replace));
    assert_eq!(flow.read("key.pem")?, old_key, "restored");
    Ok(())
}

/// Another run was between the two files when this run looked at them, and has
/// saved both since. Nothing was interrupted.
#[tokio::test]
async fn backup_that_the_other_run_has_deleted_is_not_an_error() -> Result<()> {
    for (days, expected) in [("30", None), ("9999", Some(KeyFile::Replace))] {
        for extra in [vec![], vec!["--force"]] {
            let flow = Flow::new().await?;
            let (_, old_key) = flow.write_old_pair()?;
            let key = flow.path("key.pem");
            fs::write(key_backup::path_for(&key), old_key)?;
            fs::write(&key, new_pair()?.1)?;
            // The certificate is just being written.
            fs::write(flow.path("cert.pem"), "")?;
            let lock = run_lock::acquire(&key).await?;
            let args = [&["--days", days], extra.as_slice()].concat();
            let decision = decide_after(&flow, &args, |state| {
                save_new_pair(state)?;
                fs::remove_file(key_backup::path_for(&state.path("key.pem")))?;
                drop(lock);
                Ok(())
            })
            .await?;
            assert_eq!(decision, expected, "{args:?}");
        }
    }
    Ok(())
}

/// The hook may start another run, or take its time.
#[tokio::test]
async fn lock_is_released_before_the_cert_issued_hook() -> Result<()> {
    let flow = Flow::new().await?;
    let pause = Pause::new(&flow)?;
    let hook = pause.script.display().to_string();
    let args = ["--on-cert-issued", &hook];
    let (first, lock) = tokio::join!(flow.run(&args), async {
        pause.wait_until_reached().await?;
        let lock = run_lock::try_acquire(&flow.path("key.pem")).await;
        fs::write(&pause.go, "")?;
        lock
    });
    first?;
    assert!(lock?.is_some(), "the lock must be free");
    Ok(())
}

/// The key cannot be written any more. The CA must not issue a certificate
/// then: nobody could use it.
#[tokio::test]
async fn key_is_on_disk_before_the_ca_issues_the_certificate() -> Result<()> {
    let flow = Flow::with_challenge().await?;
    let hook = flow.path("break.sh");
    let folder = flow.path("keys").display().to_string();
    write_hook(
        &hook,
        &format!("#!/bin/sh\nrm -rf '{folder}'\n: > '{folder}'\n"),
    )?;
    let hook_arg = hook.display().to_string();
    let key = flow.path("keys").join("key.pem");
    let err = error_of(
        flow.run_to(
            &flow.path("cert.pem"),
            &key,
            &["--challenge-type", "dns-01", "--dns-hook", &hook_arg],
        )
        .await,
    );
    assert!(err.contains("private key"), "{err}");
    assert!(flow.payloads("/finalize/1")?.is_empty(), "nothing issued");
    Ok(())
}
