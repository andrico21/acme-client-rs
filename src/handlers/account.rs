//! Account-management subcommands (generate-key, account, deactivate-account, key-rollover).

use crate::fs_secure;
use crate::fs_secure::Overwrite;
use std::path::Path;
use tokio::task;

use anyhow::{Context as _, Result};

use crate::account_key::load_account_key_with_password;
use crate::cli::{Cli, OutputFormat};
use crate::csr::encrypt_private_key;
use crate::jws::{AccountKey, KeyAlgorithm};
use crate::password::Password;
use crate::{build_client, outln};

use super::parse_eab;
/// Generates a new account key, optionally encrypts it with `password`, and writes it to `path`.
///
/// # Errors
///
/// Fails if `password` is blank, if key generation or PEM encoding fails, if `password` is `Some` and
/// PBES2 (scrypt + AES-256-CBC) encryption fails, or if the write fails: a path
/// rejected by the path guard (on Linux: system location or `.ssh`), an existing file
/// without `force` (a symlink is refused even with `force`), an invalid target
/// path, or an I/O error creating the parent directory or writing the file.
/// A panic in a blocking task is returned as an error.
///
/// # Panics
///
/// Never panics; panics in the blocking encryption or write tasks are converted to errors.
// cancel-safe before the final `spawn_blocking` write: pure compute (and an
// off-runtime scrypt task) with no external side effects. NOT cancel-safe
// once the write task is spawned: `spawn_blocking` detaches, so a dropped
// await leaves the blocking task running to completion and the secret file
// may be created after the caller has gone away. There is still no DNS,
// network, or CA-side mutation.
pub(crate) async fn cmd_generate_key(
    path: &Path,
    algorithm: KeyAlgorithm,
    force: bool,
    fmt: OutputFormat,
    silent: bool,
    password: Option<&Password>,
) -> Result<()> {
    use secrecy::ExposeSecret as _;
    if let Some(given) = password {
        given.refuse_blank()?;
    }
    let key = AccountKey::generate(algorithm)?;
    let pem = zeroize::Zeroizing::new(key.to_pkcs8_pem()?);
    let encrypted = password.is_some();
    let bytes_to_write: zeroize::Zeroizing<Vec<u8>> = if let Some(pw) = password {
        // scrypt N=16384 ≈ 16 MiB / hundreds of ms — must not block reactor.
        let pem_for_task = pem.clone();
        let pw_for_task = pw.secret().clone();
        let encrypted_pem = task::spawn_blocking(move || {
            encrypt_private_key(&pem_for_task, pw_for_task.expose_secret())
        })
        .await
        .context("scrypt encryption task panicked")??;
        zeroize::Zeroizing::new(encrypted_pem.into_bytes())
    } else {
        zeroize::Zeroizing::new(pem.as_bytes().to_vec())
    };
    let path_owned = path.to_path_buf();
    let path_display = path.display().to_string();
    task::spawn_blocking(move || {
        fs_secure::write_secret_file(
            &path_owned,
            &bytes_to_write,
            if force {
                Overwrite::Allow
            } else {
                Overwrite::Forbid
            },
        )
    })
    .await
    .context("write_secret_file task panicked")?
    .with_context(|| format!("failed to write key to {path_display}"))?;
    if !silent {
        if fmt == OutputFormat::Json {
            outln!(
                "{}",
                serde_json::json!({
                    "command": "generate-key",
                    "algorithm": format!("{algorithm}"),
                    "path": path.display().to_string(),
                    "encrypted": encrypted,
                })
            );
        } else if encrypted {
            outln!(
                "{algorithm} account key saved to {} (encrypted)",
                path.display()
            );
        } else {
            outln!("{algorithm} account key saved to {}", path.display());
        }
    }
    Ok(())
}

/// Registers an ACME account (or retrieves the existing account for the key,
/// RFC 8555 §7.3) and prints its status and URL unless `--silent` is set.
///
/// `contact` addresses are sent as `mailto:` URLs; `eab_kid` and `eab_hmac_key`
/// must be given together.
///
/// # Errors
///
/// Fails if `build_client` fails (directory URL, account key/password, directory
/// fetch, or invalid account URL), if `parse_eab` rejects the EAB arguments, or
/// if `create_account` fails (EAB signing, server-required EAB, transport, CA
/// rejection, invalid account location, or invalid response JSON).
// NOT cancel-safe: creates ACME account on CA + EAB binding. Drop after
// POST leaves account registered remotely; caller loses the account URL.
pub(crate) async fn cmd_account(
    cli: &Cli,
    contact: Vec<String>,
    agree_tos: bool,
    eab_kid: Option<&str>,
    eab_hmac_key: Option<secrecy::SecretString>,
) -> Result<()> {
    let mut client = build_client(cli).await?;
    let contact_urls = (!contact.is_empty()).then(|| {
        contact
            .into_iter()
            .map(|address| format!("mailto:{address}"))
            .collect()
    });
    let eab = parse_eab(
        eab_kid,
        eab_hmac_key
            .as_ref()
            .map(<secrecy::SecretString as secrecy::ExposeSecret<str>>::expose_secret),
    )?;
    let eab_ref = eab.as_ref().map(|(kid, key)| (kid.as_str(), key));
    let account = client
        .create_account(contact_urls, agree_tos, eab_ref)
        .await?;
    super::emit_result(
        cli,
        || {
            serde_json::json!({
                "command": "account",
                "status": format!("{}", account.status),
                "url": client.account_url(),
            })
        },
        || {
            outln!("Account status: {}", account.status);
            if let Some(url) = client.account_url() {
                outln!("Account URL:    {url}");
            }
        },
    );
    Ok(())
}

/// Irreversibly deactivates the current ACME account on the CA (RFC 8555 §7.3.6)
/// and prints the returned status unless `--silent` is set.
///
/// # Errors
///
/// Fails if `build_client` fails (directory URL, account key/password, directory
/// fetch, or invalid account URL), if no account URL is configured
/// (`--account-url`, `ACME_ACCOUNT_URL`, or config `account_url`; this command
/// does not look the account up), or if `deactivate_account` fails (transport,
/// CA rejection, or invalid response JSON).
// NOT cancel-safe: deactivates account on CA — irreversible side effect.
pub(crate) async fn cmd_deactivate(cli: &Cli) -> Result<()> {
    let mut client = build_client(cli).await?;
    let account = client.deactivate_account().await?;
    super::emit_result(
        cli,
        || {
            serde_json::json!({
                "command": "deactivate-account",
                "status": format!("{}", account.status),
            })
        },
        || outln!("Account status: {}", account.status),
    );
    Ok(())
}

/// Rotates the account key on the CA to the key stored at `new_key_path`
/// (RFC 8555 §7.3.5).
///
/// If no account URL is configured, looks up the account for the current key,
/// or registers one when `agree_tos` is true (creation sends no contact or EAB).
/// Neither the old nor the new key file is modified; the caller must switch to
/// the new key afterwards. Prints a confirmation unless `--silent` is set.
///
/// # Errors
///
/// Fails if the new key's password is blank or its file cannot be read,
/// the new key file cannot be read, parsed, or decrypted, or `build_client`
/// fails (directory URL, current account
/// key/password, directory fetch, or invalid account URL); if account lookup
/// fails (including no existing account) or creation fails (transport, CA
/// rejection, EAB-required CA, or invalid account location/response JSON); or if
/// `key_change` fails (JWK/signing errors, transport, or CA rejection). The
/// account URL is always set before `key_change` is called.
// NOT cancel-safe: rotates account key on CA. Drop after key-change POST
// but before caller saves the new key reference leaves account using new
// key with no local record.
pub(crate) async fn cmd_key_rollover(
    cli: &Cli,
    new_key_path: &Path,
    new_key_password: Option<secrecy::SecretString>,
    new_key_password_file: Option<&Path>,
    agree_tos: bool,
) -> Result<()> {
    let password = cli
        .password_files
        .resolve(
            "--new-key-password",
            new_key_password.as_ref(),
            new_key_password_file,
        )
        .await?;
    // Nothing is written, but from now on the account depends on this key.
    if let Some(given) = &password {
        given.refuse_blank()?;
    }
    let new_key =
        load_account_key_with_password(new_key_path, password.as_ref().map(Password::expose))
            .await?;
    let mut client = build_client(cli).await?;

    // key-change requires KID signing; look up account if URL not provided
    if client.account_url().is_none() {
        if agree_tos {
            drop(client.create_account(None, true, None).await?);
        } else {
            drop(client.lookup_account().await?);
        }
    }

    client.key_change(&new_key).await?;
    super::emit_result(
        cli,
        || {
            serde_json::json!({
                "command": "key-rollover",
                "new_key": new_key_path.display().to_string(),
            })
        },
        || {
            outln!("Account key rolled over successfully");
            outln!("From now on, use the new key: {}", new_key_path.display());
        },
    );
    Ok(())
}
