//! Commands must not lose or expose a private key.
//!
//! Every test runs a whole command against the mock CA of `flow_tests`.
#![expect(
    clippy::missing_errors_doc,
    clippy::missing_panics_doc,
    clippy::panic_in_result_fn,
    reason = "a test fails by panicking and has no published docs"
)]

use std::fs;
#[cfg(target_os = "linux")]
use std::io::{PipeReader, Write as _, pipe};
#[cfg(target_os = "linux")]
use std::os::fd::AsRawFd as _;
use std::path::{Path, PathBuf};

use anyhow::{Context as _, Result};

use super::flow_tests::{Flow, error_of, is_pair, json_route, new_pair};
use crate::csr::encrypt_private_key;
use crate::jws::{AccountKey, KeyAlgorithm};
#[cfg(unix)]
use crate::test_support::{CapturedLog, write_hook};
#[cfg(unix)]
use tracing::subscriber;

/// The CA was not contacted at all, not even for its directory.
pub(super) fn assert_ca_not_contacted(flow: &Flow) -> Result<()> {
    let paths = flow.requested_paths()?;
    assert!(paths.is_empty(), "the CA was contacted: {paths:?}");
    Ok(())
}

// ── A run is a renewal only if the old certificate and key belong together ──

#[tokio::test]
async fn key_of_another_certificate_is_kept() -> Result<()> {
    let flow = Flow::new().await?;
    let (old_cert, _) = flow.write_old_pair()?;
    let (_, other_key) = new_pair()?;
    fs::write(flow.path("key.pem"), &other_key)?;
    // `--ari` would contact the CA before anything is ordered.
    let err = error_of(flow.run(&["--ari", "--days", "9999"]).await);
    assert!(err.contains("does not belong to"), "{err}");
    assert!(err.contains("--force"), "{err}");
    assert_eq!(flow.read("key.pem")?, other_key);
    assert_eq!(flow.read("cert.pem")?, old_cert);
    assert_ca_not_contacted(&flow)
}

#[tokio::test]
async fn key_is_kept_if_the_certificate_file_is_not_a_certificate() -> Result<()> {
    for content in ["", "placeholder\n"] {
        let flow = Flow::new().await?;
        let (_, old_key) = flow.write_old_pair()?;
        fs::write(flow.path("cert.pem"), content)?;
        let err = error_of(flow.run(&[]).await);
        assert!(err.contains("--force"), "{err}");
        assert_eq!(flow.read("key.pem")?, old_key);
        assert_eq!(flow.read("cert.pem")?, content);
        assert_ca_not_contacted(&flow)?;
    }
    Ok(())
}

/// The error message of the first run tells the user to keep this key.
#[tokio::test]
async fn key_of_a_failed_first_issue_is_kept_by_the_next_run() -> Result<()> {
    let flow = Flow::new().await?;
    drop(flow.save_with_torn_write().await?);
    let new_key = flow.read("key.pem")?;
    let requests = flow.requested_paths()?.len();
    for extra in [vec![], vec!["--days", "30"]] {
        let err = error_of(flow.run(&extra).await);
        assert!(err.contains("--force"), "{err}");
        assert_eq!(flow.read("key.pem")?, new_key);
    }
    assert_eq!(flow.requested_paths()?.len(), requests, "no request");
    Ok(())
}

#[tokio::test]
async fn force_replaces_the_key_of_another_certificate() -> Result<()> {
    let flow = Flow::new().await?;
    drop(flow.write_old_pair()?);
    fs::write(flow.path("key.pem"), new_pair()?.1)?;
    flow.run(&["--force"]).await?;
    assert!(flow.has_pair()?, "the certificate must fit the key");
    Ok(())
}

#[tokio::test]
async fn reuse_key_does_not_replace_another_key() -> Result<()> {
    let flow = Flow::new().await?;
    let (_, pinned) = new_pair()?;
    let (_, other_key) = new_pair()?;
    fs::write(flow.path("pinned.key"), &pinned)?;
    fs::write(flow.path("key.pem"), &other_key)?;
    let pinned_arg = flow.path("pinned.key").display().to_string();
    let err = error_of(flow.run(&["--reuse-key", &pinned_arg]).await);
    assert!(err.contains("--force"), "{err}");
    assert_eq!(flow.read("key.pem")?, other_key);
    assert_ca_not_contacted(&flow)?;

    flow.run(&["--reuse-key", &pinned_arg, "--force"]).await?;
    assert!(
        is_pair(&flow.read("cert.pem")?, &pinned)?,
        "pinned key used"
    );
    Ok(())
}

#[tokio::test]
async fn encrypted_key_is_compared_with_the_key_password() -> Result<()> {
    let flow = Flow::new().await?;
    let (_, old_key) = flow.write_old_pair()?;
    let encrypted = encrypt_private_key(&old_key, "hunter2")?;
    fs::write(flow.path("key.pem"), &encrypted)?;

    for args in [vec![], vec!["--key-password", "wrong"]] {
        let err = error_of(flow.run(&args).await);
        assert!(err.contains("--force"), "{err}");
        assert_eq!(flow.read("key.pem")?, encrypted);
        assert_ca_not_contacted(&flow)?;
    }

    flow.run(&["--key-password", "hunter2"]).await?;
    let new_key = flow.read("key.pem")?;
    assert_ne!(new_key, encrypted);
    assert!(
        new_key.starts_with("-----BEGIN ENCRYPTED PRIVATE KEY-----"),
        "{new_key}"
    );
    Ok(())
}

#[tokio::test]
async fn encrypted_key_of_another_certificate_is_kept() -> Result<()> {
    let flow = Flow::new().await?;
    drop(flow.write_old_pair()?);
    let encrypted = encrypt_private_key(&new_pair()?.1, "hunter2")?;
    fs::write(flow.path("key.pem"), &encrypted)?;
    let err = error_of(flow.run(&["--key-password", "hunter2"]).await);
    assert!(err.contains("does not belong to"), "{err}");
    assert_eq!(flow.read("key.pem")?, encrypted);
    assert_ca_not_contacted(&flow)
}

#[tokio::test]
async fn key_that_cannot_be_compared_is_kept() -> Result<()> {
    let flow = Flow::new().await?;
    drop(flow.write_old_pair()?);
    let foreign = "-----BEGIN RSA PRIVATE KEY-----\nAAAA\n-----END RSA PRIVATE KEY-----\n";
    fs::write(flow.path("key.pem"), foreign)?;
    let err = error_of(flow.run(&[]).await);
    assert!(err.contains("cannot tell whether"), "{err}");
    assert!(err.contains("--force"), "{err}");
    assert_eq!(flow.read("key.pem")?, foreign);
    assert_ca_not_contacted(&flow)
}

#[tokio::test]
async fn certificate_without_a_key_file_is_still_skipped_or_renewed() -> Result<()> {
    let flow = Flow::new().await?;
    let (old_cert, _) = flow.write_old_pair()?;
    fs::remove_file(flow.path("key.pem"))?;
    flow.run(&["--days", "30"]).await?;
    assert_eq!(flow.read("cert.pem")?, old_cert);
    assert_ca_not_contacted(&flow)?;
    flow.run(&["--days", "9999"]).await?;
    assert!(flow.has_pair()?, "the certificate must fit the key");
    Ok(())
}

// ── A password that can be read only once ───────────────────────────────────

/// A pipe that holds `content`, and its path. The second reader gets nothing.
#[cfg(target_os = "linux")]
fn password_pipe(content: &str) -> Result<(PipeReader, String)> {
    let (reader, mut writer) = pipe()?;
    writer.write_all(content.as_bytes())?;
    let path = format!("/dev/fd/{}", reader.as_raw_fd());
    Ok((reader, path))
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn account_key_password_can_come_from_a_pipe() -> Result<()> {
    let flow = Flow::new().await?;
    fs::remove_file(flow.path("account.key"))?;
    let (_reader, path) = password_pipe("hunter2\n")?;
    flow.run(&[
        "--generate-account-key-if-missing",
        "--account-key-password-file",
        &path,
    ])
    .await?;
    assert!(flow.read("account.key")?.contains("ENCRYPTED PRIVATE KEY"));
    assert!(flow.has_pair()?, "the certificate must fit the key");
    Ok(())
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn renewal_can_read_the_key_password_from_a_pipe() -> Result<()> {
    let flow = Flow::new().await?;
    let (_, old_key) = flow.write_old_pair()?;
    let encrypted = encrypt_private_key(&old_key, "hunter2")?;
    fs::write(flow.path("key.pem"), &encrypted)?;
    let (_reader, path) = password_pipe("hunter2\n")?;
    flow.run(&["--key-password-file", &path]).await?;
    let new_key = flow.read("key.pem")?;
    assert_ne!(new_key, encrypted);
    assert!(new_key.contains("ENCRYPTED PRIVATE KEY"), "{new_key}");
    Ok(())
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn one_pipe_can_serve_both_passwords() -> Result<()> {
    let flow = Flow::new().await?;
    fs::remove_file(flow.path("account.key"))?;
    let (_reader, path) = password_pipe("hunter2\n")?;
    flow.run(&[
        "--generate-account-key-if-missing",
        "--account-key-password-file",
        &path,
        "--key-password-file",
        &path,
    ])
    .await?;
    for name in ["account.key", "key.pem"] {
        let pem = flow.read(name)?;
        assert!(pem.contains("ENCRYPTED PRIVATE KEY"), "{name}: {pem}");
    }
    Ok(())
}

#[tokio::test]
async fn unreadable_key_password_file_refused_before_order() -> Result<()> {
    let flow = Flow::new().await?;
    let missing = flow.path("no-such-file").display().to_string();
    let err = error_of(flow.run(&["--key-password-file", &missing]).await);
    assert!(err.contains("no-such-file"), "{err}");
    assert!(flow.orders()?.is_empty(), "no order may be placed");
    Ok(())
}

// ── A blank password never protects a key ───────────────────────────────────

/// Every way to give a blank password with `option`.
fn blank_passwords(flow: &Flow, option: &str) -> Result<Vec<[String; 2]>> {
    let empty = flow.path("empty.txt");
    fs::write(&empty, "")?;
    let blank = flow.path("blank.txt");
    fs::write(&blank, "  \nhunter2\n")?;
    let file_option = format!("{option}-file");
    Ok(vec![
        [option.to_owned(), String::new()],
        [option.to_owned(), "  ".to_owned()],
        [file_option.clone(), empty.display().to_string()],
        [file_option, blank.display().to_string()],
    ])
}

#[tokio::test]
async fn blank_key_password_is_refused_by_run() -> Result<()> {
    let flow = Flow::new().await?;
    for [option, value] in blank_passwords(&flow, "--key-password")? {
        let err = error_of(flow.run(&[&option, &value]).await);
        assert!(err.contains("blank"), "{option} {value:?}: {err}");
        assert!(err.contains(&option), "{err}");
        assert!(!flow.path("key.pem").exists(), "no key may be written");
        assert!(flow.orders()?.is_empty(), "no order may be placed");
    }
    Ok(())
}

#[tokio::test]
async fn blank_key_password_is_refused_by_finalize() -> Result<()> {
    let flow = Flow::new().await?;
    let url = flow.url("/finalize/1");
    let key = flow.path("key.pem").display().to_string();
    for [option, value] in blank_passwords(&flow, "--key-password")? {
        let err = error_of(
            flow.command(&[
                "finalize",
                "--finalize-url",
                &url,
                "--key-output",
                &key,
                &option,
                &value,
                "example.com",
            ])
            .await,
        );
        assert!(err.contains("blank"), "{option} {value:?}: {err}");
        assert!(!flow.path("key.pem").exists(), "no key may be written");
        assert_ca_not_contacted(&flow)?;
    }
    Ok(())
}

#[tokio::test]
async fn blank_password_is_refused_for_a_new_account_key() -> Result<()> {
    let flow = Flow::new().await?;
    fs::remove_file(flow.path("account.key"))?;
    for [option, value] in blank_passwords(&flow, "--account-key-password")? {
        let results = [
            flow.command(&[&option, &value, "generate-key"]).await,
            flow.run(&["--generate-account-key-if-missing", &option, &value])
                .await,
        ];
        for result in results {
            let err = error_of(result);
            assert!(err.contains("blank"), "{option} {value:?}: {err}");
            assert!(!flow.path("account.key").exists(), "no key may be written");
        }
    }
    assert_ca_not_contacted(&flow)
}

#[tokio::test]
async fn blank_new_key_password_is_refused_by_key_rollover() -> Result<()> {
    let flow = Flow::new().await?;
    let new_key = AccountKey::generate(KeyAlgorithm::Es256)?;
    fs::write(flow.path("new.key"), new_key.to_pkcs8_pem()?)?;
    let new_key_arg = flow.path("new.key").display().to_string();
    for [option, value] in blank_passwords(&flow, "--new-key-password")? {
        let err = error_of(
            flow.command(&["key-rollover", "--new-key", &new_key_arg, &option, &value])
                .await,
        );
        assert!(err.contains("blank"), "{option} {value:?}: {err}");
        assert_ca_not_contacted(&flow)?;
    }
    Ok(())
}

#[cfg(unix)]
#[tokio::test]
async fn blank_password_with_an_unencrypted_account_key_warns() -> Result<()> {
    let flow = Flow::new().await?;
    let token = "dG9rZW4";
    for [option, value] in blank_passwords(&flow, "--account-key-password")? {
        let log = CapturedLog::default();
        let guard = subscriber::set_default(log.subscriber());
        flow.command(&[
            &option,
            &value,
            "show-dns-01",
            "--domain",
            "example.com",
            "--token",
            token,
        ])
        .await?;
        drop(guard);
        let warnings = log.lines_with("not protected by a password")?;
        assert_eq!(warnings.len(), 1, "{option} {value:?}: {warnings:?}");
    }
    Ok(())
}

/// `openssl` before 3.5 cannot read the Ed25519 keys of this client, and it
/// can change the owner of the key file.
#[cfg(unix)]
#[tokio::test]
async fn unencrypted_account_key_warning_recommends_a_new_key() -> Result<()> {
    let flow = Flow::new().await?;
    let log = CapturedLog::default();
    let guard = subscriber::set_default(log.subscriber());
    flow.run(&["--account-key-password", "hunter2"]).await?;
    drop(guard);
    let warning = log.lines_with("NOT encrypted")?.join("\n");
    assert!(warning.contains("generate-key"), "{warning}");
    assert!(warning.contains("key-rollover"), "{warning}");
    assert!(!warning.contains("openssl"), "{warning}");
    Ok(())
}

/// The project's own documents. The folder can also hold local notes, which
/// are nobody's advice to users.
const DOCUMENTS: [&str; 12] = [
    "AGENTS.md",
    "CHANGELOG.md",
    "PARAMETER-FLOW.md",
    "PATH-GUARD.md",
    "PQC-PHASE-0.md",
    "PQC-PLAN.md",
    "README-IMAGE.md",
    "README.RUS.md",
    "README.md",
    "RUST_GUIDELINES.md",
    "TESTING.md",
    "acme-client-rs.toml.example",
];

/// The same advice must not come back in a document, a message or a help text.
#[test]
fn nothing_recommends_openssl_to_encrypt_a_key() -> Result<()> {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    let mut files = DOCUMENTS.map(|name| root.join(name)).to_vec();
    let mut folders = vec![root.join("src")];
    while let Some(folder) = folders.pop() {
        for entry in fs::read_dir(folder)? {
            let path = entry?.path();
            if path.is_dir() {
                folders.push(path);
            } else {
                files.push(path);
            }
        }
    }
    assert!(files.contains(&root.join("src/account_key.rs")));
    for file in files {
        let text = fs::read_to_string(&file)
            .with_context(|| format!("failed to read {}", file.display()))?;
        // Split, so that this file does not match.
        for advice in [concat!("openssl ", "pkcs8"), concat!("-top", "k8")] {
            assert!(!text.contains(advice), "{advice} in {}", file.display());
        }
    }
    Ok(())
}

/// 2.5.4 encrypted new keys with an empty password if it was given one. Such
/// a key must still load, or its owner could not replace it.
#[cfg(unix)]
#[tokio::test]
async fn account_key_encrypted_with_an_empty_password_loads_with_a_warning() -> Result<()> {
    let flow = Flow::new().await?;
    let encrypted = encrypt_private_key(&flow.read("account.key")?, "")?;
    fs::write(flow.path("account.key"), encrypted)?;
    let log = CapturedLog::default();
    let guard = subscriber::set_default(log.subscriber());
    flow.run(&["--account-key-password", ""]).await?;
    drop(guard);
    assert_eq!(log.lines_with("not protected by a password")?.len(), 1);
    Ok(())
}

#[cfg(unix)]
#[tokio::test]
async fn blank_key_password_with_an_unencrypted_key_warns_until_renewal() -> Result<()> {
    let flow = Flow::new().await?;
    let (_, old_key) = flow.write_old_pair()?;
    for [option, value] in blank_passwords(&flow, "--key-password")? {
        let log = CapturedLog::default();
        let guard = subscriber::set_default(log.subscriber());
        // Not due yet, so no key is written.
        flow.run(&["--days", "30", &option, &value]).await?;
        drop(guard);
        let warnings = log.lines_with("not protected by a password")?;
        assert_eq!(warnings.len(), 1, "{option} {value:?}: {warnings:?}");

        let err = error_of(flow.run(&["--days", "9999", &option, &value]).await);
        assert!(err.contains("blank"), "{err}");
        assert_eq!(flow.read("key.pem")?, old_key);
        assert!(flow.orders()?.is_empty(), "no order may be placed");
    }
    Ok(())
}

/// The file with a reused key is kept as it is, so a password changes nothing.
#[cfg(unix)]
#[tokio::test]
async fn password_for_a_reused_key_file_warns_and_reports_an_unencrypted_key() -> Result<()> {
    let flow = Flow::new().await?;
    let (_, key) = new_pair()?;
    fs::write(flow.path("key.pem"), &key)?;
    let key_arg = flow.path("key.pem").display().to_string();
    let seen = flow.path("seen.txt");
    let hook = flow.path("hook.sh");
    write_hook(
        &hook,
        &format!(
            "#!/bin/sh\nprintf %s \"$ACME_KEY_ENCRYPTED\" > {}\n",
            seen.display()
        ),
    )?;
    let hook_arg = hook.display().to_string();
    for password in ["", "hunter2"] {
        let log = CapturedLog::default();
        let guard = subscriber::set_default(log.subscriber());
        flow.run(&[
            "--reuse-key",
            &key_arg,
            "--key-password",
            password,
            "--on-cert-issued",
            &hook_arg,
        ])
        .await?;
        drop(guard);
        assert_eq!(flow.read("key.pem")?, key);
        assert_eq!(flow.read("seen.txt")?, "false", "password {password:?}");
        assert_eq!(log.lines_with("not protected by a password")?.len(), 1);
    }
    Ok(())
}

// ── The account key, the certificate and its key are three files ────────────

/// `name` in the test directory, written in a way that is equal only after
/// it is resolved.
fn indirect(flow: &Flow, name: &str) -> PathBuf {
    flow.path("sub").join("..").join(name)
}

#[tokio::test]
async fn run_refuses_outputs_that_are_the_same_file() -> Result<()> {
    let flow = Flow::new().await?;
    fs::create_dir_all(flow.path("sub"))?;
    let account_key = flow.read("account.key")?;
    let cases = [
        ("account.key", "key.pem", "is the account key"),
        ("cert.pem", "account.key", "is the account key"),
        ("both.pem", "both.pem", "the same file"),
    ];
    for (cert, key, message) in cases {
        for extra in [vec![], vec!["--force"], vec!["--ari", "--days", "30"]] {
            let err = error_of(
                flow.run_to(&flow.path(cert), &indirect(&flow, key), &extra)
                    .await,
            );
            assert!(err.contains(message), "{cert} {key} {extra:?}: {err}");
            assert_eq!(flow.read("account.key")?, account_key);
            assert!(!flow.path("both.pem").exists(), "nothing may be written");
            assert_ca_not_contacted(&flow)?;
        }
    }
    Ok(())
}

#[cfg(unix)]
#[tokio::test]
async fn run_refuses_outputs_that_are_links_to_the_same_file() -> Result<()> {
    use std::os::unix::fs::symlink;

    let flow = Flow::new().await?;
    let account_key = flow.read("account.key")?;
    symlink("account.key", flow.path("account-symlink"))?;
    fs::hard_link(flow.path("account.key"), flow.path("account-hard-link"))?;
    // The target does not exist, but the first write would create it.
    symlink("new.pem", flow.path("new-symlink"))?;
    let (_, key) = flow.write_old_pair()?;
    fs::hard_link(flow.path("key.pem"), flow.path("key-hard-link"))?;
    let cases = [
        ("account-symlink", "key.pem", "is the account key"),
        ("account-hard-link", "key.pem", "is the account key"),
        ("cert.pem", "account-hard-link", "is the account key"),
        ("new-symlink", "new.pem", "the same file"),
        ("key-hard-link", "key.pem", "the same file"),
    ];
    for (cert, key_name, message) in cases {
        let err = error_of(
            flow.run_to(&flow.path(cert), &flow.path(key_name), &["--force"])
                .await,
        );
        assert!(err.contains(message), "{cert} {key_name}: {err}");
        assert_ca_not_contacted(&flow)?;
    }
    assert_eq!(flow.read("account.key")?, account_key);
    assert_eq!(flow.read("key.pem")?, key);
    assert!(!flow.path("new.pem").exists(), "nothing may be written");
    Ok(())
}

#[tokio::test]
async fn missing_account_key_is_not_generated_into_an_output_file() -> Result<()> {
    let flow = Flow::new().await?;
    fs::remove_file(flow.path("account.key"))?;
    for (cert, key) in [("account.key", "key.pem"), ("cert.pem", "account.key")] {
        let err = error_of(
            flow.run_to(
                &flow.path(cert),
                &flow.path(key),
                &["--generate-account-key-if-missing"],
            )
            .await,
        );
        assert!(err.contains("is the account key"), "{err}");
        assert!(!flow.path("account.key").exists(), "nothing may be written");
    }
    assert_ca_not_contacted(&flow)
}

#[tokio::test]
async fn finalize_and_download_cert_refuse_the_account_key() -> Result<()> {
    let flow = Flow::new().await?;
    let account_key = flow.read("account.key")?;
    fs::hard_link(flow.path("account.key"), flow.path("hard-link"))?;
    let finalize_url = flow.url("/finalize/1");
    let cert_url = flow.url("/cert/1");
    #[cfg(unix)]
    let names = ["account.key", "hard-link"];
    #[cfg(not(unix))]
    let names = ["account.key"];
    for name in names {
        let output = flow.path(name).display().to_string();
        let results = [
            flow.command(&[
                "finalize",
                "--finalize-url",
                &finalize_url,
                "--key-output",
                &output,
                "--force",
                "example.com",
            ])
            .await,
            flow.command(&["download-cert", &cert_url, "--output", &output])
                .await,
        ];
        for result in results {
            let err = error_of(result);
            assert!(err.contains("is the account key"), "{name}: {err}");
            assert_eq!(flow.read(name)?, account_key);
        }
    }
    assert_ca_not_contacted(&flow)
}

// ── A download that is not the right certificate changes nothing ────────────

/// Downloads that are not a certificate.
const NOT_A_CERTIFICATE: [&str; 4] = [
    "",
    "<html><body>Bad gateway</body></html>",
    "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n",
    "-----BEGIN PUBLIC KEY-----\nAAAA\n-----END PUBLIC KEY-----\n",
];

#[tokio::test]
async fn renewal_keeps_the_old_pair_if_the_download_is_wrong() -> Result<()> {
    let (other_cert, _) = new_pair()?;
    let downloads = NOT_A_CERTIFICATE.into_iter().chain([other_cert.as_str()]);
    for download in downloads {
        let flow = Flow::with_download(download).await?;
        let (old_cert, old_key) = flow.write_old_pair()?;
        let err = error_of(flow.run(&["--days", "9999", "--force"]).await);
        assert!(err.contains("certificate"), "{download:?}: {err}");
        assert_eq!(flow.read("cert.pem")?, old_cert, "{download:?}");
        assert_eq!(flow.read("key.pem")?, old_key, "{download:?}");
    }
    Ok(())
}

#[tokio::test]
async fn first_issue_writes_nothing_if_the_download_is_wrong() -> Result<()> {
    let flow = Flow::with_download("").await?;
    let err = error_of(flow.run(&[]).await);
    assert!(err.contains("certificate"), "{err}");
    assert!(!flow.path("cert.pem").exists(), "no certificate file");
    assert!(!flow.path("key.pem").exists(), "no key file");
    Ok(())
}

#[tokio::test]
async fn download_cert_keeps_the_old_file_if_the_download_is_wrong() -> Result<()> {
    for download in NOT_A_CERTIFICATE {
        let flow = Flow::with_download(download).await?;
        let (old_cert, _) = flow.write_old_pair()?;
        let url = flow.url("/cert/1");
        let output = flow.path("cert.pem").display().to_string();
        let err = error_of(
            flow.command(&["download-cert", &url, "--output", &output])
                .await,
        );
        assert!(err.contains("certificate"), "{download:?}: {err}");
        assert_eq!(flow.read("cert.pem")?, old_cert, "{download:?}");
    }
    Ok(())
}

#[tokio::test]
async fn download_cert_accepts_a_chain_with_text_around_it() -> Result<()> {
    let chain = format!("subject=leaf\n{}\n{}", new_pair()?.0, new_pair()?.0);
    let flow = Flow::with_download(&chain).await?;
    let url = flow.url("/cert/1");
    let output = flow.path("cert.pem").display().to_string();
    flow.command(&["download-cert", &url, "--output", &output])
        .await?;
    assert_eq!(flow.read("cert.pem")?, chain);
    Ok(())
}

// ── Setups that worked in 2.5.4 and must not be refused ─────────────────────

/// The first certificate is written through the link, so only the folder of
/// its target must be writable.
#[cfg(unix)]
#[tokio::test]
async fn certificate_can_be_a_link_to_a_file_that_does_not_exist_yet() -> Result<()> {
    use std::fs::Permissions;
    use std::os::unix::fs::{PermissionsExt as _, symlink};

    let flow = Flow::new().await?;
    let links = flow.path("links");
    fs::create_dir_all(&links)?;
    fs::create_dir_all(flow.path("data"))?;
    symlink("../data/cert.pem", links.join("cert.pem"))?;
    fs::set_permissions(&links, Permissions::from_mode(0o555))?;
    let result = flow
        .run_to(&links.join("cert.pem"), &flow.path("key.pem"), &[])
        .await;
    fs::set_permissions(&links, Permissions::from_mode(0o755))?;
    result?;
    assert!(
        is_pair(&flow.read("data/cert.pem")?, &flow.read("key.pem")?)?,
        "the certificate must fit the key"
    );
    assert!(links.join("cert.pem").is_symlink(), "the link must stay");
    Ok(())
}

/// Most filesystems allow file names of up to 255 bytes.
#[cfg(target_os = "linux")]
#[tokio::test]
async fn output_names_can_be_as_long_as_the_filesystem_allows() -> Result<()> {
    let flow = Flow::new().await?;
    let cert = flow.path(&"c".repeat(255));
    let key = flow.path(&"k".repeat(255));
    flow.run_to(&cert, &key, &[]).await?;
    assert!(
        is_pair(&fs::read_to_string(&cert)?, &fs::read_to_string(&key)?)?,
        "the certificate must fit the key"
    );

    let too_long = flow.path(&"x".repeat(256));
    let orders = flow.orders()?.len();
    for (cert_path, key_path, option) in [
        (&too_long, &key, "--cert-output"),
        (&cert, &too_long, "--key-output"),
    ] {
        let err = error_of(flow.run_to(cert_path, key_path, &["--force"]).await);
        assert!(err.contains(option), "{err}");
        assert_eq!(flow.orders()?.len(), orders, "no order may be placed");
    }
    Ok(())
}

/// Registering an account accepts the terms of the CA, so it must not happen
/// for a command that cannot succeed.
#[tokio::test]
async fn revoke_cert_registers_no_account_if_the_ca_cannot_revoke() -> Result<()> {
    let flow = Flow::without_revocation().await?;
    drop(flow.write_old_pair()?);
    let cert = flow.path("cert.pem").display().to_string();
    for extra in [vec!["--agree-tos"], vec![]] {
        let mut args = vec!["revoke-cert", &cert];
        args.extend(extra);
        let err = error_of(flow.command(&args).await);
        assert!(
            err.contains("does not offer certificate revocation"),
            "{err}"
        );
    }
    assert_eq!(flow.requested_paths()?, ["/directory", "/directory"]);
    Ok(())
}

/// The renewal window is not open, but the certificate lacks a domain.
#[tokio::test]
async fn new_domain_is_noticed_if_the_certificate_file_starts_with_a_key() -> Result<()> {
    let window = serde_json::json!({ "suggestedWindow": {
        "start": "2999-01-01T00:00:00Z", "end": "2999-01-02T00:00:00Z",
    }});
    let route = json_route("GET", "/renewal-info", "HTTP/1.1 200 OK", None, &window);
    let flow = Flow::with_routes(vec![route]).await?;
    let (cert, key) = flow.write_old_pair()?;
    fs::write(flow.path("cert.pem"), format!("{key}{cert}"))?;
    let args = ["--ari", "--reissue-on-mismatch", "--force"];
    flow.run(&args).await?;
    assert!(flow.orders()?.is_empty(), "not due, and the same domain");
    flow.run(&[args.as_slice(), &["www.example.com"]].concat())
        .await?;
    assert_eq!(flow.orders()?.len(), 1, "a certificate for both domains");
    Ok(())
}

// ── Only a certificate may be sent to the CA ────────────────────────────────

/// Files without a certificate that can be revoked, each with the line endings
/// of Unix and of Windows. All but the first two hold a private key.
fn files_without_a_certificate(cert_pem: &str, key_pem: &str) -> Vec<String> {
    // On Windows, rcgen writes the line endings of Windows.
    let [cert, key] = [cert_pem, key_pem].map(|pem| pem.replace("\r\n", "\n"));
    let body =
        |pem: &str| -> String { pem.lines().filter(|line| !line.starts_with('-')).collect() };
    let contents = [
        "placeholder\n".to_owned(),
        cert.replace("CERTIFICATE", "CERTIFICATE REQUEST"),
        key.clone(),
        // The wrong label.
        format!(
            "-----BEGIN CERTIFICATE-----\n{}\n-----END CERTIFICATE-----\n",
            body(&key)
        ),
        // No end of the certificate.
        format!("{}{key}", cert.replace("-----END CERTIFICATE-----\n", "")),
    ];
    let windows = contents.clone().map(|text| text.replace('\n', "\r\n"));
    [contents, windows].concat()
}

#[tokio::test]
async fn file_without_a_certificate_is_not_sent_to_the_ca() -> Result<()> {
    let flow = Flow::new().await?;
    let (cert, key) = new_pair()?;
    let path = flow.path("wrong.pem").display().to_string();
    for content in files_without_a_certificate(&cert, &key) {
        fs::write(&path, &content)?;
        for command in ["revoke-cert", "renewal-info"] {
            let err = error_of(flow.command(&[command, &path]).await);
            assert!(err.contains("wrong.pem"), "{content}\n{err}");
        }
    }
    assert_ca_not_contacted(&flow)
}

#[tokio::test]
async fn revoke_cert_sends_only_the_first_certificate_of_the_file() -> Result<()> {
    use base64::Engine as _;
    use base64::engine::general_purpose::URL_SAFE_NO_PAD;

    let flow = Flow::new().await?;
    let (cert, key) = new_pair()?;
    let (issuer, _) = new_pair()?;
    let path = flow.path("combined.pem").display().to_string();
    let contents = [
        cert.clone(),
        format!("{key}{cert}{issuer}"),
        format!("{cert}{issuer}{key}"),
        format!("some text\n{cert}{key}"),
    ];
    for content in &contents {
        fs::write(&path, content)?;
        flow.command(&["revoke-cert", &path]).await?;
        flow.command(&["renewal-info", &path]).await?;
    }
    let expected = serde_json::json!({
        "certificate": URL_SAFE_NO_PAD.encode(pem::parse(&cert)?.contents()),
    });
    let sent = flow.payloads("/revoke-cert")?;
    assert_eq!(sent, vec![expected; contents.len()]);
    Ok(())
}
