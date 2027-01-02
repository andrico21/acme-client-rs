//! A run that is killed or fails while it saves must not lose a private key,
//! and the next run must repair what is left.
#![expect(
    clippy::missing_errors_doc,
    clippy::missing_panics_doc,
    clippy::panic_in_result_fn,
    reason = "a test fails by panicking and has no published docs"
)]

use core::time::Duration;
use std::env;
use std::ffi::OsStr;
use std::fs;
use std::io::{self, ErrorKind};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::thread;

use anyhow::{Context as _, Result};
use tokio::time::sleep;

#[cfg(target_os = "linux")]
use super::flow_tests::save_to;
use super::flow_tests::{Flow, error_of, is_pair, new_pair, save_in};
use super::key_backup;
use super::key_safety_tests::assert_ca_not_contacted;
#[cfg(target_os = "linux")]
use super::save::overwrite;
use crate::csr::encrypt_private_key;

/// The backup of `key.pem`.
fn backup_of(flow: &Flow) -> PathBuf {
    key_backup::path_for(&flow.path("key.pem"))
}

/// The certificate and key files are a new pair, and nothing else is left.
fn assert_renewed(flow: &Flow, old_cert: &str) -> Result<()> {
    assert_ne!(flow.read("cert.pem")?, old_cert, "renewed");
    assert!(flow.has_pair()?, "the certificate must fit the key");
    assert!(!backup_of(flow).exists(), "the backup must be deleted");
    Ok(())
}

// ── Killed while saving ─────────────────────────────────────────────────────

/// Tells the child process of [`killed_child`] where to save a new pair.
const CHILD_FOLDER: &str = "ACME_TEST_CHILD_FOLDER";
/// Tells it how much of the certificate to write before it stops.
const CHILD_BYTES: &str = "ACME_TEST_CHILD_BYTES";
/// Tells it to restore the backup instead, and to stop before the last step.
const CHILD_RESTORES: &str = "ACME_TEST_CHILD_RESTORES";

/// Write the first `CHILD_BYTES` bytes of the certificate, or do not touch the
/// file at all. Then report that and wait to be killed.
fn write_and_wait(path: &Path, pem: &[u8]) -> io::Result<()> {
    if let Some(count) = env::var(CHILD_BYTES)
        .ok()
        .and_then(|text| text.parse().ok())
    {
        fs::write(path, pem.get(..count).unwrap_or(pem))?;
    }
    stop_at(path)
}

/// Report that this process reached the point where it is to be killed, with a
/// file next to `path`, and wait.
fn stop_at(path: &Path) -> io::Result<()> {
    fs::write(path.with_file_name("reached"), "")?;
    thread::sleep(Duration::from_secs(60));
    Err(io::Error::other("the test did not kill this process"))
}

/// Not a test of its own: the process that [`start_child`] starts.
#[tokio::test]
async fn killed_child() -> Result<()> {
    let Ok(folder) = env::var(CHILD_FOLDER) else {
        return Ok(());
    };
    if env::var(CHILD_RESTORES).is_ok() {
        let key = Path::new(&folder).join("key.pem");
        let kept = key_backup::replaced_path(&key);
        return key_backup::restore_with(&key, &kept, |_, _| stop_at(&key));
    }
    let (leaf, key) = new_pair()?;
    let chain = format!("{leaf}{}", new_pair()?.0);
    save_in(Path::new(&folder), &chain, &key, write_and_wait).await
}

/// Start a process that saves a new pair in the folder of `flow`. It waits
/// after it replaced the key and wrote `cert_bytes` bytes of the certificate.
async fn start_saving(flow: &Flow, cert_bytes: Option<usize>) -> Result<Child> {
    let bytes = cert_bytes.map(|count| (CHILD_BYTES, count.to_string()));
    start_child(flow, bytes).await
}

/// Start [`killed_child`] for the folder of `flow`, and wait until it stops.
async fn start_child(flow: &Flow, option: Option<(&str, String)>) -> Result<Child> {
    let mut command = Command::new(env::current_exe()?);
    let _: &mut Command = command
        .args([
            "--exact",
            "handlers::run_flow::interrupted_run_tests::killed_child",
        ])
        .env(CHILD_FOLDER, flow.folder())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    if let Some((name, value)) = option {
        let _: &mut Command = command.env(name, value);
    }
    let mut child = command.spawn()?;
    let reached = flow.path("reached");
    for _ in 0_u32..600 {
        if reached.exists() || child.try_wait()?.is_some() {
            break;
        }
        sleep(Duration::from_millis(50)).await;
    }
    fs::remove_file(&reached).context("the process reached the point where it stops")?;
    Ok(child)
}

/// Kill a process of [`start_child`].
fn kill(mut child: Child) -> Result<()> {
    let was_running = child.try_wait()?.is_none();
    child.kill()?;
    let status = child.wait()?;
    assert!(was_running && !status.success(), "killed: {status}");
    Ok(())
}

/// Start a process that saves a new pair, and kill it at that point.
async fn kill_while_saving(flow: &Flow, cert_bytes: Option<usize>) -> Result<()> {
    kill(start_saving(flow, cert_bytes).await?)
}

/// A part of a new private key.
fn random_password() -> Result<String> {
    let key = new_pair()?.1;
    key.lines().nth(2).map(str::to_owned).context("three lines")
}

#[tokio::test]
async fn run_killed_between_the_two_files_is_repaired_by_the_next_run() -> Result<()> {
    let random = random_password()?;
    for password in [None, Some(random.as_str())] {
        let flow = Flow::new().await?;
        let (old_cert, plain_key) = flow.write_old_pair()?;
        let old_key = match password {
            Some(secret) => encrypt_private_key(&plain_key, secret)?,
            None => plain_key,
        };
        fs::write(flow.path("key.pem"), &old_key)?;
        let option = password.map(|secret| ["--key-password", secret]);
        let extra: Vec<&str> = option.iter().flatten().copied().collect();

        kill_while_saving(&flow, None).await?;
        assert_eq!(flow.read("cert.pem")?, old_cert, "not replaced yet");
        assert_ne!(flow.read("key.pem")?, old_key, "already replaced");
        assert_eq!(fs::read_to_string(backup_of(&flow))?, old_key);

        // Not due, so this run only repairs the pair.
        flow.run(&[&["--days", "30"], extra.as_slice()].concat())
            .await?;
        assert_eq!(flow.read("cert.pem")?, old_cert);
        assert_eq!(flow.read("key.pem")?, old_key);
        assert!(!backup_of(&flow).exists(), "the backup was moved back");
        assert_ca_not_contacted(&flow)?;

        // Killed again, and this time the renewal is due.
        kill_while_saving(&flow, None).await?;
        flow.run(&[&["--days", "9999"], extra.as_slice()].concat())
            .await?;
        assert_ne!(flow.read("cert.pem")?, old_cert, "renewed");
        assert!(!backup_of(&flow).exists(), "the backup must be deleted");
        let new_key = flow.read("key.pem")?;
        assert_ne!(new_key, old_key);
        assert_eq!(new_key.contains("ENCRYPTED"), password.is_some());
    }
    Ok(())
}

/// The new chain has more than 1000 bytes, and its first certificate fewer.
#[tokio::test]
async fn run_killed_while_it_writes_the_certificate_is_repaired() -> Result<()> {
    for cert_bytes in [0, 10, 300, 1000] {
        let flow = Flow::new().await?;
        let (old_cert, old_key) = flow.write_old_pair()?;
        kill_while_saving(&flow, Some(cert_bytes)).await?;
        assert_eq!(flow.read("cert.pem")?.len(), cert_bytes);
        assert_eq!(fs::read_to_string(backup_of(&flow))?, old_key);
        let current_key = flow.read("key.pem")?;
        flow.run(&["--days", "30"]).await?;
        assert_renewed(&flow, &old_cert)?;
        assert_eq!(replaced_keys(&flow)?, [current_key]);
    }
    Ok(())
}

// ── Restoring a backup never destroys a key ─────────────────────────────────

/// The content of all keys that were replaced by a backup of `key.pem`.
fn replaced_keys(flow: &Flow) -> Result<Vec<String>> {
    flow.file_names()?
        .iter()
        .filter(|name| name.starts_with(".acme-replaced."))
        .map(|name| flow.read(name))
        .collect()
}

/// The CA has issued the certificate for the key of `finalize`, but it was not
/// downloaded yet when `run` repairs the files.
#[tokio::test]
async fn key_of_finalize_survives_the_repair_of_an_interrupted_run() -> Result<()> {
    let flow = Flow::new().await?;
    let (old_cert, old_key) = flow.write_old_pair()?;
    kill_while_saving(&flow, None).await?;
    let key_arg = flow.path("key.pem").display().to_string();
    let url = flow.url("/finalize/1");
    let args = [
        "finalize",
        "--force",
        "--finalize-url",
        &url,
        "--key-output",
        &key_arg,
        "example.com",
    ];
    flow.command(&args).await?;
    let ordered_key = flow.read("key.pem")?;
    assert_ne!(ordered_key, old_key);

    flow.run(&["--days", "30"]).await?;
    assert_eq!(flow.read("cert.pem")?, old_cert);
    assert_eq!(flow.read("key.pem")?, old_key, "restored");
    assert!(!backup_of(&flow).exists(), "the backup was moved back");
    assert_eq!(replaced_keys(&flow)?, [ordered_key.as_str()]);

    let cert_arg = flow.path("ordered.pem").display().to_string();
    let cert_url = flow.url("/cert/1");
    flow.command(&["download-cert", "--output", &cert_arg, &cert_url])
        .await?;
    assert!(is_pair(&flow.read("ordered.pem")?, &ordered_key)?, "a pair");
    Ok(())
}

/// The same, but the run was killed while it wrote the certificate, so there is
/// nothing to restore, and the next run renews.
#[tokio::test]
async fn key_of_finalize_survives_the_renewal_of_a_cut_off_certificate() -> Result<()> {
    for cert_bytes in [0, 300] {
        let flow = Flow::new().await?;
        let (old_cert, _) = flow.write_old_pair()?;
        kill_while_saving(&flow, Some(cert_bytes)).await?;
        let key_arg = flow.path("key.pem").display().to_string();
        let url = flow.url("/finalize/1");
        let options = ["--force", "--finalize-url", &url, "--key-output", &key_arg];
        flow.command(&[&["finalize"], options.as_slice(), &["example.com"]].concat())
            .await?;
        let ordered_key = flow.read("key.pem")?;
        flow.run(&["--days", "30"]).await?;
        assert_renewed(&flow, &old_cert)?;
        assert_ne!(flow.read("key.pem")?, ordered_key);
        assert_eq!(replaced_keys(&flow)?, [ordered_key]);
    }
    Ok(())
}

#[tokio::test]
async fn run_killed_while_it_restores_the_backup_loses_no_key() -> Result<()> {
    let flow = Flow::new().await?;
    let (old_cert, old_key) = flow.write_old_pair()?;
    kill_while_saving(&flow, None).await?;
    let new_key = flow.read("key.pem")?;

    kill(start_child(&flow, Some((CHILD_RESTORES, "1".to_owned()))).await?)?;
    assert_eq!(flow.read("key.pem")?, new_key, "the path is never missing");
    assert_eq!(fs::read_to_string(backup_of(&flow))?, old_key);
    assert_eq!(replaced_keys(&flow)?, [new_key.as_str()]);

    flow.run(&["--days", "30"]).await?;
    assert_eq!(flow.read("cert.pem")?, old_cert);
    assert_eq!(flow.read("key.pem")?, old_key, "restored");
    assert!(!backup_of(&flow).exists(), "the backup was moved back");
    // The second attempt keeps the key once more.
    assert_eq!(replaced_keys(&flow)?, [new_key.as_str(), &new_key]);
    assert_ca_not_contacted(&flow)
}

#[tokio::test]
async fn nothing_is_restored_if_the_current_key_cannot_be_kept() -> Result<()> {
    let flow = Flow::new().await?;
    let key = flow.path("key.pem");
    let taken = flow.path("taken");
    let names = [&key, &backup_of(&flow), &taken];
    for path in names {
        fs::write(path, path.display().to_string())?;
    }
    let err = error_of(key_backup::restore(&key, &taken));
    assert!(err.contains(&taken.display().to_string()), "{err}");
    for path in names {
        assert_eq!(fs::read_to_string(path)?, path.display().to_string());
    }
    Ok(())
}

/// Nothing is lost then, so no other copy is needed.
#[tokio::test]
async fn key_that_is_the_same_as_the_backup_is_not_kept() -> Result<()> {
    let flow = Flow::new().await?;
    let (_, old_key) = flow.write_old_pair()?;
    let key = flow.path("key.pem");
    for is_same_file in [true, false] {
        if is_same_file {
            fs::hard_link(&key, backup_of(&flow))?;
        } else {
            fs::write(backup_of(&flow), &old_key)?;
        }
        key_backup::restore(&key, &key_backup::replaced_path(&key))?;
        assert_eq!(flow.read("key.pem")?, old_key);
        assert_eq!(flow.file_names()?, ["account.key", "cert.pem", "key.pem"]);
    }
    Ok(())
}

// ── What a backup means at the start of a run ───────────────────────────────

#[tokio::test]
async fn stale_backup_is_deleted() -> Result<()> {
    let flow = Flow::new().await?;
    let (cert, key) = flow.write_old_pair()?;
    // Killed after the certificate was saved, or before the key was replaced.
    for is_same_file in [false, true] {
        if is_same_file {
            fs::hard_link(flow.path("key.pem"), backup_of(&flow))?;
        } else {
            fs::write(backup_of(&flow), new_pair()?.1)?;
        }
        flow.run(&["--days", "30"]).await?;
        assert!(!backup_of(&flow).exists(), "the backup must be deleted");
        assert_eq!(flow.read("cert.pem")?, cert);
        assert_eq!(flow.read("key.pem")?, key);
    }
    assert_ca_not_contacted(&flow)
}

#[tokio::test]
async fn backup_that_fits_the_certificate_is_restored() -> Result<()> {
    // Where hard links do not work, a killed run can leave no key at all.
    for has_new_key in [true, false] {
        let flow = Flow::new().await?;
        let (cert, key) = flow.write_old_pair()?;
        fs::rename(flow.path("key.pem"), backup_of(&flow))?;
        if has_new_key {
            fs::write(flow.path("key.pem"), new_pair()?.1)?;
        }
        flow.run(&["--days", "30"]).await?;
        assert_eq!(replaced_keys(&flow)?.len(), usize::from(has_new_key));
        assert_eq!(flow.read("key.pem")?, key);
        assert_eq!(flow.read("cert.pem")?, cert);
        assert!(!backup_of(&flow).exists(), "the backup was moved back");
        assert_ca_not_contacted(&flow)?;
        flow.run(&["--days", "9999"]).await?;
        assert_renewed(&flow, &cert)?;
    }
    Ok(())
}

#[tokio::test]
async fn cut_off_certificate_with_a_backup_is_renewed_without_force() -> Result<()> {
    let (leaf, _) = new_pair()?;
    let chain = format!("{leaf}{leaf}");
    let cut = |count: usize| chain.get(..count).unwrap_or_default().to_owned();
    for content in [
        String::new(),
        "\0".repeat(100),
        cut(5),
        cut(300),
        cut(leaf.len().saturating_sub(10)),
        cut(leaf.len().saturating_add(5)),
        cut(leaf.len().saturating_add(300)),
    ] {
        let flow = Flow::new().await?;
        let current_key = new_pair()?.1;
        fs::write(flow.path("cert.pem"), &content)?;
        fs::write(flow.path("key.pem"), &current_key)?;
        fs::write(backup_of(&flow), new_pair()?.1)?;
        flow.run(&["--days", "30"]).await?;
        assert_renewed(&flow, &content)?;
        assert_eq!(replaced_keys(&flow)?, [current_key]);
    }
    Ok(())
}

/// The content of the certificate, key and backup files. `None`: no file.
type Files = [Option<String>; 3];

fn read_files(flow: &Flow) -> Files {
    [flow.path("cert.pem"), flow.path("key.pem"), backup_of(flow)]
        .map(|path| fs::read_to_string(path).ok())
}

/// States in which nobody can tell what the backup is for.
fn unclear_states() -> Result<Vec<Files>> {
    let (cert, key) = new_pair()?;
    let other = || new_pair().map(|pair| pair.1);
    let locked = encrypt_private_key(&key, &random_password()?)?;
    let complete_junk = "placeholder\n".to_owned();
    Ok(vec![
        [Some(cert.clone()), Some(other()?), Some(other()?)],
        [Some(cert.clone()), None, Some(other()?)],
        [Some(cert.clone()), Some(other()?), Some(String::new())],
        [Some(cert), Some(other()?), Some(locked)],
        [Some(complete_junk), Some(other()?), Some(key.clone())],
        [None, Some(other()?), Some(key)],
    ])
}

fn write_files(flow: &Flow, files: &Files) -> Result<()> {
    let paths = [flow.path("cert.pem"), flow.path("key.pem"), backup_of(flow)];
    for (path, content) in paths.iter().zip(files) {
        if let Some(text) = content {
            fs::write(path, text)?;
        }
    }
    Ok(())
}

#[tokio::test]
async fn unclear_backup_stops_the_run_and_nothing_is_changed() -> Result<()> {
    for files in unclear_states()? {
        let flow = Flow::new().await?;
        write_files(&flow, &files)?;
        let key_arg = flow.path("key.pem").display().to_string();
        for extra in [vec![], vec!["--ari"], vec!["--reuse-key", &key_arg]] {
            let err = error_of(flow.run(&extra).await);
            let backup = backup_of(&flow).display().to_string();
            assert!(err.contains(&backup), "{err}");
            assert_eq!(read_files(&flow), files);
            assert_ca_not_contacted(&flow)?;
        }
    }
    Ok(())
}

/// `--force` replaces the key, but the backup may be the only copy of another.
#[tokio::test]
async fn force_keeps_an_unclear_backup_under_another_name() -> Result<()> {
    for files in unclear_states()? {
        let flow = Flow::new().await?;
        write_files(&flow, &files)?;
        flow.run(&["--force"]).await?;
        assert!(flow.has_pair()?, "the certificate must fit the key");
        assert!(!backup_of(&flow).exists(), "the backup was renamed");
        let names = flow.file_names()?;
        let kept: Vec<_> = names
            .iter()
            .filter(|name| name.starts_with(".acme-old."))
            .collect();
        let [name] = kept.as_slice() else {
            anyhow::bail!("one backup expected: {names:?}");
        };
        assert_eq!(Some(flow.read(name)?), files[2]);
    }
    Ok(())
}

#[cfg(unix)]
#[tokio::test]
async fn backup_that_is_a_link_stops_the_run() -> Result<()> {
    use std::os::unix::fs::symlink;

    let flow = Flow::new().await?;
    let (_, key) = flow.write_old_pair()?;
    fs::rename(flow.path("key.pem"), flow.path("elsewhere"))?;
    fs::write(flow.path("key.pem"), new_pair()?.1)?;
    symlink("elsewhere", backup_of(&flow))?;
    let err = error_of(flow.run(&[]).await);
    assert!(err.contains("not a regular file"), "{err}");
    assert_eq!(flow.read("elsewhere")?, key);
    assert_ca_not_contacted(&flow)
}

#[tokio::test]
async fn encrypted_backup_needs_the_key_password() -> Result<()> {
    let flow = Flow::new().await?;
    let (_, plain_key) = flow.write_old_pair()?;
    let password = random_password()?;
    let locked = encrypt_private_key(&plain_key, &password)?;
    fs::write(backup_of(&flow), &locked)?;
    let new_key = encrypt_private_key(&new_pair()?.1, &password)?;
    fs::write(flow.path("key.pem"), &new_key)?;
    for extra in [vec![], vec!["--key-password", "wrong"]] {
        let err = error_of(flow.run(&extra).await);
        assert!(err.contains("password"), "{err}");
        assert_eq!(flow.read("key.pem")?, new_key);
        assert_eq!(fs::read_to_string(backup_of(&flow))?, locked);
        assert_ca_not_contacted(&flow)?;
    }
    flow.run(&["--days", "30", "--key-password", &password])
        .await?;
    assert_eq!(flow.read("key.pem")?, locked);
    assert!(!backup_of(&flow).exists(), "the backup was moved back");
    Ok(())
}

#[tokio::test]
async fn two_certificates_in_one_folder_never_share_a_backup() -> Result<()> {
    let flow = Flow::new().await?;
    let (cert, key) = new_pair()?;
    let mut backups = Vec::new();
    for name in ["a", "b"] {
        let key_path = flow.path(&format!("{name}.key"));
        fs::write(flow.path(&format!("{name}.pem")), &cert)?;
        fs::write(&key_path, new_pair()?.1)?;
        backups.push(key_backup::path_for(&key_path));
    }
    let [first, second] = backups.as_slice() else {
        anyhow::bail!("two backups");
    };
    assert_ne!(first, second);
    let run = async |name: &str| {
        let cert_path = flow.path(&format!("{name}.pem"));
        let key_path = flow.path(&format!("{name}.key"));
        flow.run_to(&cert_path, &key_path, &["--days", "30"]).await
    };

    // The backup of `a` must not help `b`.
    fs::write(first, &key)?;
    let other_key = flow.read("b.key")?;
    let err = error_of(run("b").await);
    assert!(err.contains("does not belong to"), "{err}");
    assert_eq!(flow.read("b.key")?, other_key);
    assert_eq!(fs::read_to_string(first)?, key);

    run("a").await?;
    assert_eq!(flow.read("a.key")?, key);
    assert!(!first.exists(), "the backup was moved back");
    assert_eq!(flow.read("b.key")?, other_key);
    Ok(())
}

#[tokio::test]
async fn backup_name_has_a_fixed_length() {
    let length = |key: &str| {
        key_backup::path_for(Path::new(key))
            .file_name()
            .map(OsStr::len)
    };
    assert_eq!(length("k"), length(&"k".repeat(255)));
}

// ── A file that cannot be saved ─────────────────────────────────────────────

/// The owner, mode and other names of the certificate file must stay, so it is
/// never replaced by another file. This also keeps a mounted file working.
#[cfg(unix)]
#[tokio::test]
async fn certificate_is_overwritten_in_place_and_the_old_key_mode_is_restored() -> Result<()> {
    use std::fs::Permissions;
    use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};

    let flow = Flow::new().await?;
    drop(flow.write_old_pair()?);
    for name in ["cert.pem", "key.pem"] {
        fs::set_permissions(flow.path(name), Permissions::from_mode(0o640))?;
    }
    fs::hard_link(flow.path("cert.pem"), flow.path("other-name.pem"))?;
    let key_before = fs::metadata(flow.path("key.pem"))?;

    kill_while_saving(&flow, None).await?;
    let backup = fs::metadata(backup_of(&flow))?;
    assert_eq!(backup.mode() & 0o777, 0o640);
    assert_eq!(
        (backup.uid(), backup.gid()),
        (key_before.uid(), key_before.gid())
    );
    flow.run(&["--days", "30"]).await?;
    assert_eq!(fs::metadata(flow.path("key.pem"))?.mode() & 0o777, 0o640);

    flow.run(&[]).await?;
    assert_eq!(fs::metadata(flow.path("cert.pem"))?.mode() & 0o777, 0o640);
    assert_eq!(flow.read("other-name.pem")?, flow.read("cert.pem")?);
    assert!(flow.has_pair()?, "the certificate must fit the key");
    Ok(())
}

/// The key is replaced, but its folder cannot be synced: only `root` can open
/// a folder without the read permission.
#[cfg(unix)]
#[tokio::test]
async fn error_after_the_key_was_replaced_restores_the_old_pair() -> Result<()> {
    use std::fs::Permissions;
    use std::os::unix::fs::PermissionsExt as _;

    let flow = Flow::new().await?;
    let (old_cert, old_key) = flow.write_old_pair()?;
    let folder = flow.path("keys");
    fs::create_dir_all(&folder)?;
    let key = folder.join("key.pem");
    fs::rename(flow.path("key.pem"), &key)?;
    fs::set_permissions(&folder, Permissions::from_mode(0o333))?;
    let is_root = fs::read_dir(&folder).is_ok();
    let result = flow.run_to(&flow.path("cert.pem"), &key, &[]).await;
    fs::set_permissions(&folder, Permissions::from_mode(0o755))?;
    if is_root {
        return result;
    }
    let err = error_of(result);
    assert!(err.contains("were restored"), "{err}");
    assert_eq!(fs::read_to_string(&key)?, old_key);
    assert_eq!(flow.read("cert.pem")?, old_cert);
    assert!(!key_backup::exists(&key), "no backup is left");
    let new_key = err
        .lines()
        .find_map(|line| line.strip_prefix("  its private key: "))
        .context("the error names the new key")?;
    assert_ne!(Path::new(new_key), key);
    assert!(fs::read_to_string(new_key)?.contains("PRIVATE KEY"));
    Ok(())
}

// ── The lock of a run that saves its files ──────────────────────────────────

/// The lock file for `key.pem`.
#[cfg(unix)]
fn lock_file_of(flow: &Flow) -> PathBuf {
    key_backup::hidden_path(&flow.path("key.pem"), "lock")
}

/// The other process is between the two files.
#[cfg(unix)]
#[tokio::test]
async fn run_stops_while_another_process_holds_the_lock() -> Result<()> {
    // The backup is new, or from a run that was cut off.
    for is_cut_off in [false, true] {
        let flow = Flow::new().await?;
        drop(flow.write_old_pair()?);
        if is_cut_off {
            fs::rename(flow.path("key.pem"), backup_of(&flow))?;
            fs::write(flow.path("cert.pem"), "")?;
        }
        let other = start_saving(&flow, None).await?;
        let before = read_files(&flow);
        assert!(before.iter().all(Option::is_some), "{before:?}");
        for option in ["--ari", "--force"] {
            let err = error_of(flow.run(&[option]).await);
            assert!(err.contains("another run is already"), "{err}");
            assert_eq!(read_files(&flow), before);
        }
        assert!(flow.orders()?.is_empty(), "no order may be placed");
        kill(other)?;
    }
    Ok(())
}

#[cfg(unix)]
#[tokio::test]
async fn lock_of_a_killed_run_does_not_block_the_next_run() -> Result<()> {
    let flow = Flow::new().await?;
    let (old_cert, _) = flow.write_old_pair()?;
    let other = start_saving(&flow, None).await?;
    let err = error_of(flow.run(&[]).await);
    assert!(err.contains("another run is already"), "{err}");
    kill(other)?;
    assert!(lock_file_of(&flow).exists(), "nobody deleted the file");
    flow.run(&[]).await?;
    assert_renewed(&flow, &old_cert)?;
    assert_eq!(
        fs::read(lock_file_of(&flow))?,
        b"",
        "empty, and never deleted"
    );
    Ok(())
}

/// For example `flock key.pem acme-client-rs run`, or a script that keeps the
/// lock while it starts the client twice.
#[cfg(unix)]
#[tokio::test]
async fn locks_of_other_programs_do_not_stop_a_run() -> Result<()> {
    for is_first_run_killed in [false, true] {
        let flow = Flow::new().await?;
        let (old_cert, _) = flow.write_old_pair()?;
        let mut locks = Vec::new();
        let mut lock = |name: &str| -> Result<()> {
            let file = fs::File::open(flow.path(name))?;
            file.try_lock()?;
            locks.push(file);
            Ok(())
        };
        lock("key.pem")?;
        lock("cert.pem")?;
        if is_first_run_killed {
            kill_while_saving(&flow, None).await?;
            lock("key.pem")?;
        }
        flow.run(&[]).await?;
        drop(locks);
        assert_renewed(&flow, &old_cert)?;
    }
    Ok(())
}

/// Whether the error `err` names the file `path`. On Windows, and if the folder
/// for temporary files is a link, it can name the resolved path instead.
fn names_file(err: &str, path: &Path) -> Result<bool> {
    let resolved = fs::canonicalize(path)?;
    let mut names = [path, &resolved].into_iter();
    Ok(names.any(|name| err.contains(&name.display().to_string())))
}

/// The only file with a temporary name, which must hold `content` and be
/// named in the error `err`.
fn assert_kept(flow: &Flow, content: &str, err: &str) -> Result<()> {
    let mut found = Vec::new();
    for name in flow.file_names()? {
        if name.starts_with(".acme-tmp.") && flow.read(&name)? == content {
            found.push(flow.path(&name));
        }
    }
    let [path] = found.as_slice() else {
        anyhow::bail!("one file expected: {found:?}");
    };
    assert!(names_file(err, path)?, "{err}");
    Ok(())
}

/// There is no room for the new certificate next to the old one. Here because
/// the path of the temporary file would be too long, which is not reported as
/// a missing permission either.
#[cfg(target_os = "linux")]
#[tokio::test]
async fn certificate_without_room_changes_nothing_and_keeps_the_new_key() -> Result<()> {
    for has_old_pair in [true, false] {
        let flow = Flow::new().await?;
        let (old_cert, old_key) = new_pair()?;
        let mut folder = flow.path("deep");
        while folder.as_os_str().len() < 3800 {
            folder.push("d".repeat(200));
        }
        let left = 4080_usize.saturating_sub(folder.as_os_str().len());
        folder.push("d".repeat(left.min(250)));
        fs::create_dir_all(&folder)?;
        let cert = folder.join("c");
        if has_old_pair {
            fs::write(&cert, &old_cert)?;
            fs::write(flow.path("key.pem"), &old_key)?;
        }
        let (new_cert, new_key) = new_pair()?;
        let paths = [cert.as_path(), &flow.path("key.pem")];
        let err = error_of(save_to(paths, &new_cert, &new_key, overwrite).await);
        assert!(err.contains("https://ca.example/cert/1"), "{err}");
        assert!(err.contains("RECOVERY COMMAND"), "{err}");
        assert_kept(&flow, &new_key, &err)?;
        assert_eq!(cert.exists(), has_old_pair);
        assert_eq!(flow.path("key.pem").exists(), has_old_pair);
        if has_old_pair {
            assert_eq!(fs::read_to_string(&cert)?, old_cert);
            assert_eq!(flow.read("key.pem")?, old_key);
        }
        assert!(!backup_of(&flow).exists(), "no backup is left");
    }
    Ok(())
}

/// Like a filesystem that becomes read-only: the old certificate stays, but
/// cannot be written again either.
fn refused_write(path: &Path, _pem: &[u8]) -> io::Result<()> {
    let mut permissions = fs::metadata(path)?.permissions();
    permissions.set_readonly(true);
    fs::set_permissions(path, permissions)?;
    Err(ErrorKind::ReadOnlyFilesystem.into())
}

#[tokio::test]
async fn old_key_is_restored_if_the_certificate_file_became_read_only() -> Result<()> {
    let flow = Flow::new().await?;
    let (old_cert, old_key) = flow.write_old_pair()?;
    let (new_cert, new_key) = new_pair()?;
    let err = error_of(save_in(flow.folder(), &new_cert, &new_key, refused_write).await);
    assert!(err.contains("were restored"), "{err}");
    assert_eq!(flow.read("cert.pem")?, old_cert);
    assert_eq!(flow.read("key.pem")?, old_key);
    assert!(!backup_of(&flow).exists(), "no backup is left");
    // The certificate was issued and counts against the rate limits.
    assert_kept(&flow, &new_key, &err)?;
    assert_kept(&flow, &new_cert, &err)?;
    assert!(err.contains("https://ca.example/cert/1"), "{err}");
    Ok(())
}

/// Loses the old certificate and makes it impossible to write it again.
fn destroying_write(path: &Path, _pem: &[u8]) -> io::Result<()> {
    fs::remove_file(path)?;
    fs::create_dir_all(path)?;
    Err(io::Error::other("disk on fire"))
}

#[tokio::test]
async fn nothing_is_deleted_if_the_old_pair_cannot_be_restored() -> Result<()> {
    let flow = Flow::new().await?;
    let (_, old_key) = flow.write_old_pair()?;
    let (new_cert, new_key) = new_pair()?;
    let err = error_of(save_in(flow.folder(), &new_cert, &new_key, destroying_write).await);
    assert!(err.contains("disk on fire"), "{err}");
    assert!(err.contains("RECOVERY COMMAND"), "{err}");

    assert_eq!(flow.read("key.pem")?, new_key);
    let backup = backup_of(&flow);
    assert_eq!(fs::read_to_string(&backup)?, old_key);
    assert!(err.contains(&backup.display().to_string()), "{err}");
    let names = flow.file_names()?;
    let temp_name = names
        .iter()
        .find(|name| name.starts_with(".acme-tmp."))
        .context("the new certificate is kept")?;
    let temp = flow.path(temp_name);
    assert_eq!(fs::read_to_string(&temp)?, new_cert);
    assert!(names_file(&err, &temp)?, "{err}");

    // Do what the message says. The next run then deletes the backup.
    fs::remove_dir(flow.path("cert.pem"))?;
    let _: u64 = fs::copy(&temp, flow.path("cert.pem"))?;
    fs::remove_file(&temp)?;
    flow.run(&["--days", "30"]).await?;
    assert_eq!(flow.file_names()?, ["account.key", "cert.pem", "key.pem"]);
    assert!(is_pair(&flow.read("cert.pem")?, &new_key)?, "a pair");
    Ok(())
}

/// A key whose path cannot be statted is an error, not "no key".
#[cfg(unix)]
#[tokio::test]
async fn backup_fails_if_the_key_cannot_be_statted() -> Result<()> {
    let flow = Flow::new().await?;
    let plain = flow.path("plain");
    fs::write(&plain, "x")?;
    assert!(
        key_backup::create(&plain.join("key.pem")).is_err(),
        "ENOTDIR"
    );
    Ok(())
}
