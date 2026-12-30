//! Certificate finalize / poll / download phase.
//!
//! Builds the CSR, posts it to `order.finalize`, polls until the order is
//! `valid`, downloads the certificate chain, and writes the certificate +
//! (optionally encrypted) private key to disk. Fires the `--on-cert-issued`
//! hook last.

use crate::defaults::polling;
use crate::fs_secure;
use crate::fs_secure::Overwrite;
use crate::sanitize;
use anyhow::{Context as _, Result};
use std::fs;
use std::io;
use std::path::Path;
use tokio::fs::canonicalize;
use tokio::fs::read_to_string;
use tokio::task;
use tokio::time::sleep;
use tokio::time::timeout;
use tracing::info;

use crate::client::AcmeClient;
use crate::csr::{
    build_csr_with_keypair, encrypt_private_key, generate_csr, load_keypair_from_pem_file,
};
use crate::outln;
use crate::types::{Order, OrderStatus};

use super::super::run_hook;
use super::RunContext;

/// Runs the finalize phase: builds and submits the CSR, polls until the order
/// is `valid`, downloads the certificate, saves the key and certificate, then
/// runs the `--on-cert-issued` hook.
///
/// # Errors
///
/// Fails if CSR generation or loading `--reuse-key` fails, the `finalize`
/// request or polling fails (including an `invalid` order or the 10-minute
/// timeout), the order has no certificate URL or downloading fails, the
/// password file cannot be read, key encryption fails, writing the key or
/// certificate fails (after attempting to restore the old pair), or the hook
/// fails.
// NOT cancel-safe: generates CSR (off-runtime), submits to CA, polls until
// ready, downloads cert, writes cert + private key to disk, and invokes
// on_cert_issued hook. Drop between finalize POST and disk write would
// orphan the issued certificate (not retrievable without polling order).
// The phase helpers below are immediately awaited, never spawned or raced,
// so extracting them adds no cancellation point the inline awaits did not
// already have; the contract is that the caller must not drop `finalize`.
pub(super) async fn finalize(
    ctx: &mut RunContext<'_>,
    client: &mut AcmeClient,
    order: Order,
    order_url: &url::Url,
) -> Result<()> {
    let (submitted, key_pem) = submit_csr(ctx, client, order).await?;
    let issued = poll_until_issued(ctx, client, submitted, order_url).await?;
    let cert = download_certificate(ctx, client, issued).await?;
    let password = resolve_key_password(ctx).await?;
    let (key_bytes, key_encrypted) = encode_key_bytes(key_pem, password).await?;
    let skip_key_write =
        persist_pair(ctx, key_bytes, &cert, |path, pem| fs::write(path, pem)).await?;
    report_key_saved(ctx, skip_key_write, key_encrypted);
    report_certificate(ctx, &cert.pem, key_encrypted);
    run_cert_issued_hook(ctx, key_encrypted).await?;

    Ok(())
}

/// Generates a fresh CSR key pair (or loads `--reuse-key`) and submits the CSR
/// to the order's `finalize` URL.
///
/// # Errors
///
/// Fails if the `--reuse-key` file cannot be read or parsed, CSR generation
/// fails, the blocking CSR task panics, or the `finalize` request fails
/// (transport error, non-success status, or invalid response JSON).
// NOT cancel-safe: submits the CSR to the CA; dropping after the finalize POST
// can leave an issued order/certificate that this run will not poll/download/write.
async fn submit_csr(
    ctx: &RunContext<'_>,
    client: &mut AcmeClient,
    order: Order,
) -> Result<(Order, zeroize::Zeroizing<String>)> {
    info!(
        "Step {}: Finalizing order",
        if ctx.pre_authorize { 5_i32 } else { 4_i32 }
    );
    // CSR generation involves RSA/ECDSA keygen (hundreds of ms for RSA-4096),
    // so it MUST run on the blocking pool, not the async runtime.
    let domains_for_csr = ctx.domains.clone();
    let cert_key_alg = ctx.cert_key_alg;
    let reuse_key_path = ctx.reuse_key.map(Path::to_path_buf);
    let (csr_der, key_pem) = task::spawn_blocking(move || {
        if let Some(path) = reuse_key_path {
            let kp = load_keypair_from_pem_file(&path)?;
            build_csr_with_keypair(&domains_for_csr, &kp)
        } else {
            generate_csr(&domains_for_csr, cert_key_alg)
        }
    })
    .await
    .context("CSR generation task panicked")??;
    let submitted = client.finalize_order(&order.finalize, &csr_der).await?;
    if !ctx.json && !ctx.silent {
        outln!("Order status: {}", submitted.status);
    }
    Ok((submitted, key_pem))
}

/// Polls the order URL until its status is `valid`, honoring the server's
/// `Retry-After` (capped at 5 minutes) with a 2-second default between polls.
///
/// # Errors
///
/// Fails if the order becomes `invalid`, a poll request fails, or the order
/// does not reach `valid` within 10 minutes.
// NOT cancel-safe: after finalize POST, polling is required to reach and
// retrieve the issued certificate; dropping here can orphan this run's cert.
async fn poll_until_issued(
    ctx: &RunContext<'_>,
    client: &mut AcmeClient,
    mut order: Order,
    order_url: &url::Url,
) -> Result<Order> {
    info!(
        "Step {}: Waiting for certificate issuance",
        if ctx.pre_authorize { 6_i32 } else { 5_i32 }
    );
    let poll_timeout = polling::ORDER_POLL_TIMEOUT;
    let issued = timeout(poll_timeout, async {
        while order.status != OrderStatus::Valid {
            if order.status == OrderStatus::Invalid {
                anyhow::bail!("order became invalid");
            }
            let default_sleep = polling::ACME_RESOURCE_POLL;
            let (next_order, retry_after) = client.poll_order_with_retry_after(order_url).await?;
            order = next_order;
            if !ctx.json && !ctx.silent {
                outln!("  Order status: {}", order.status);
            }
            if order.status == OrderStatus::Valid {
                break;
            }
            let sleep_for = retry_after.map_or(default_sleep, |wait| {
                wait.min(polling::ACME_RESOURCE_POLL_MAX)
            });
            sleep(sleep_for).await;
        }
        Ok::<_, anyhow::Error>(order)
    })
    .await
    .with_context(|| {
        format!(
            "order did not reach `valid` within {}s",
            poll_timeout.as_secs()
        )
    })??;
    Ok(issued)
}

/// The issued certificate, and the command that downloads it again.
pub(super) struct Issued {
    /// The PEM-encoded certificate chain returned by the CA.
    pub pem: String,
    /// The shell command that downloads the certificate again with `download-cert`.
    pub recovery: String,
}

/// Quote `value` for a POSIX shell. The certificate URL comes from the server.
fn shell_quote(value: &str) -> String {
    format!("'{}'", value.replace('\'', r"'\''"))
}

/// The `download-cert` command for a certificate that could not be saved.
pub(super) fn recovery_command(
    ctx: &RunContext<'_>,
    account_url: Option<&str>,
    cert_url: &str,
) -> String {
    let mut command = format!(
        "acme-client-rs --directory {} --account-key {}",
        shell_quote(&ctx.cli.directory),
        shell_quote(&ctx.cli.account_key.display().to_string()),
    );
    if let Some(url) = account_url {
        command.push_str(" --account-url ");
        command.push_str(&shell_quote(url));
    }
    command.push_str(" download-cert --output ");
    command.push_str(&shell_quote(&ctx.cert_output.display().to_string()));
    command.push(' ');
    command.push_str(&shell_quote(cert_url));
    command
}

/// Downloads the certificate chain for a `valid` order and builds the
/// `download-cert` recovery command.
///
/// # Errors
///
/// Fails if the order has no certificate URL or the download request fails
/// (transport error, non-success status, or a non-UTF-8 body).
// NOT cancel-safe: runs after finalize POST; dropping before disk persistence
// can lose the issued certificate for this run.
async fn download_certificate(
    ctx: &RunContext<'_>,
    client: &mut AcmeClient,
    order: Order,
) -> Result<Issued> {
    info!(
        "Step {}: Downloading certificate",
        if ctx.pre_authorize { 7_i32 } else { 6_i32 }
    );
    let cert_url = order
        .certificate
        .context("order is valid but has no certificate URL")?;
    Ok(Issued {
        pem: client.download_certificate(&cert_url).await?,
        recovery: recovery_command(ctx, client.account_url(), cert_url.as_str()),
    })
}

/// Takes the key password from `--key-password` (consuming it) or the trimmed
/// first line of `--key-password-file` when it is non-empty; `None` if neither
/// yields one.
///
/// # Errors
///
/// Fails if the `--key-password-file` cannot be read.
// cancel-safe: only consumes an in-memory CLI password synchronously or reads
// the password file; it does not modify external state.
async fn resolve_key_password(ctx: &mut RunContext<'_>) -> Result<Option<secrecy::SecretString>> {
    if let Some(pw) = ctx.key_password.take() {
        return Ok(Some(pw));
    }
    let Some(path) = ctx.key_password_file else {
        return Ok(None);
    };
    fs_secure::warn_if_world_readable_async(path, "password").await;
    let content = zeroize::Zeroizing::new(
        read_to_string(path)
            .await
            .with_context(|| format!("failed to read password file: {}", path.display()))?,
    );
    Ok(content
        .lines()
        .next()
        .map(str::trim)
        .filter(|pw| !pw.is_empty())
        .map(secrecy::SecretString::from))
}

/// Encrypts the PEM private key with `password` when given, returning the key
/// bytes and whether the key is encrypted.
///
/// # Errors
///
/// Fails if encrypting the key fails or the blocking encryption task panics.
// NOT cancel-safe: runs inside the finalized issuance tail before private-key
// persistence; cancellation can leave the issued cert/key pair incomplete.
async fn encode_key_bytes(
    key_pem: zeroize::Zeroizing<String>,
    password: Option<secrecy::SecretString>,
) -> Result<(zeroize::Zeroizing<Vec<u8>>, bool)> {
    let key_encrypted = password.is_some();
    let key_bytes: zeroize::Zeroizing<Vec<u8>> = if let Some(secret) = password {
        let key_pem_owned = key_pem;
        let encrypted = task::spawn_blocking(move || {
            use secrecy::ExposeSecret as _;
            encrypt_private_key(&key_pem_owned, secret.expose_secret()).map(String::into_bytes)
        })
        .await
        .context("scrypt encryption task panicked")??;
        zeroize::Zeroizing::new(encrypted)
    } else {
        zeroize::Zeroizing::new(key_pem.as_bytes().to_vec())
    };
    Ok((key_bytes, key_encrypted))
}

/// Writes the private key to `--key-output` with secret permissions, or only
/// re-asserts `0600` when `--reuse-key` resolves to that same file. Returns
/// whether the write was skipped.
///
/// # Errors
///
/// Fails if writing the key (or chmodding the reused key) fails, including
/// refusing an existing key file unless `--force` is set or a certificate
/// already exists at `--cert-output`, refusing a symlink or protected path, or
/// if the blocking task panics.
// NOT cancel-safe: writes or chmods the private-key path; dropping may leave
// persistence incomplete even though the order has already been finalized.
async fn persist_private_key(
    ctx: &RunContext<'_>,
    key_bytes: zeroize::Zeroizing<Vec<u8>>,
) -> Result<bool> {
    // --reuse-key path == --key-output path → on-disk file is the source of
    // truth; skip the write so we don't trip the SEC-08 "refusing to
    // overwrite" guardrail and don't re-encode an unchanged key.
    let skip_key_write = if let Some(src) = ctx.reuse_key {
        paths_resolve_same(src, ctx.key_output).await
    } else {
        false
    };
    let key_output_owned = ctx.key_output.to_path_buf();
    let key_display = ctx.key_output.display().to_string();
    if skip_key_write {
        task::spawn_blocking(move || fs_secure::ensure_secret_perms(&key_output_owned))
            .await
            .context("ensure_secret_perms task panicked")?
            .with_context(|| format!("failed to re-assert 0600 on {key_display}"))?;
    } else {
        let overwrite = if ctx.force || ctx.replacing_existing {
            Overwrite::Allow
        } else {
            Overwrite::Forbid
        };
        task::spawn_blocking(move || {
            fs_secure::write_secret_file(&key_output_owned, &key_bytes, overwrite)
        })
        .await
        .context("write_secret_file task panicked")?
        .with_context(|| format!("failed to write private key to {key_display}"))?;
    }
    Ok(skip_key_write)
}

/// Prints the private-key outcome unless `--json` or `--silent` is set.
fn report_key_saved(ctx: &RunContext<'_>, skip_key_write: bool, key_encrypted: bool) {
    if !ctx.json && !ctx.silent {
        if skip_key_write {
            outln!(
                "Private key reused from {} (not rewritten)",
                ctx.key_output.display()
            );
        } else if key_encrypted {
            outln!(
                "Private key saved to {} (encrypted)",
                ctx.key_output.display()
            );
        } else {
            outln!("Private key saved to {}", ctx.key_output.display());
        }
    }
}

/// How the certificate file is written. Tests pass one that fails.
type CertWriter = fn(&Path, &[u8]) -> io::Result<()>;

/// Write the key, then the certificate. Returns whether the key file was kept
/// as it is (`--reuse-key`).
///
/// The order matters: after a crash between the two, the old certificate is
/// still due and the next run repairs the pair. The other way round, a fresh
/// certificate without its key would make later runs skip.
///
/// # Errors
///
/// Fails if reading the old pair or writing the key fails. If writing the
/// certificate fails, returns that error; when an old pair was read, it first
/// restores it (annotating the error as restored), and if no old pair was read
/// or restoring fails, it returns the error with the `download-cert` recovery
/// command (logging any restore failure).
// NOT cancel-safe: dropping between the two writes leaves a mismatched pair.
pub(super) async fn persist_pair(
    ctx: &RunContext<'_>,
    key_bytes: zeroize::Zeroizing<Vec<u8>>,
    cert: &Issued,
    write_cert: CertWriter,
) -> Result<bool> {
    let old_pair = read_old_pair(ctx).await?;
    let skip_key_write = persist_private_key(ctx, key_bytes).await?;
    let Err(err) = persist_certificate(ctx, &cert.pem, write_cert).await else {
        return Ok(skip_key_write);
    };
    if let Some(pair) = old_pair {
        match restore_old_pair(ctx, pair, skip_key_write).await {
            Ok(()) => return Err(err.context("the old certificate and key were restored")),
            Err(error) => {
                tracing::warn!("Could not restore the old certificate and key: {error:#}");
            }
        }
    }
    Err(err.context(format!(
        "the certificate was issued but could not be saved. Its private key is in {}. \
         Fix the problem, then download the certificate with this command, adding any \
         other global options you normally use:\n  {}\n",
        ctx.key_output.display(),
        cert.recovery
    )))
}

/// The previous certificate and private key read from disk before overwriting.
struct OldPair {
    /// Raw certificate file contents.
    cert: Vec<u8>,
    /// Raw private-key file contents, zeroized on drop.
    key: zeroize::Zeroizing<Vec<u8>>,
}

/// The certificate and key on disk, or `None` unless both paths are files
/// (symlinks followed) and both can be read.
///
/// # Errors
///
/// Fails if the blocking read task panics; unreadable files yield `None`.
// cancel-safe: only reads.
async fn read_old_pair(ctx: &RunContext<'_>) -> Result<Option<OldPair>> {
    let cert_path = ctx.cert_output.to_path_buf();
    let key_path = ctx.key_output.to_path_buf();
    task::spawn_blocking(move || {
        if !cert_path.is_file() || !key_path.is_file() {
            return None;
        }
        Some(OldPair {
            cert: fs::read(&cert_path).ok()?,
            key: zeroize::Zeroizing::new(fs::read(&key_path).ok()?),
        })
    })
    .await
    .context("old certificate read task panicked")
}

/// Put the old pair back. The certificate goes first: if even that fails, the
/// new key must stay, because only it fits the certificate the CA issued.
///
/// # Errors
///
/// Fails if writing the certificate fails, if `key_unchanged` is false and
/// writing the key fails, or if the blocking task panics.
// NOT cancel-safe: dropping between the two writes leaves a mismatched pair.
async fn restore_old_pair(
    ctx: &RunContext<'_>,
    old_pair: OldPair,
    key_unchanged: bool,
) -> Result<()> {
    let cert_path = ctx.cert_output.to_path_buf();
    let key_path = ctx.key_output.to_path_buf();
    task::spawn_blocking(move || {
        fs::write(&cert_path, &old_pair.cert)
            .with_context(|| format!("failed to write {}", cert_path.display()))?;
        if key_unchanged {
            return Ok(());
        }
        fs_secure::write_secret_file(&key_path, &old_pair.key, Overwrite::Allow)
    })
    .await
    .context("restore task panicked")?
}

/// Writes the issued certificate to `--cert-output` using `write_cert`.
///
/// # Errors
///
/// Fails if `write_cert` returns an error or the blocking write task panics.
// NOT cancel-safe: writes the issued certificate to disk; dropping may leave
// certificate persistence incomplete after successful issuance.
async fn persist_certificate(
    ctx: &RunContext<'_>,
    cert: &str,
    write_cert: CertWriter,
) -> Result<()> {
    let cert_output_owned = ctx.cert_output.to_path_buf();
    let cert_bytes = cert.as_bytes().to_vec();
    let cert_display = ctx.cert_output.display().to_string();
    task::spawn_blocking(move || write_cert(&cert_output_owned, &cert_bytes))
        .await
        .context("certificate write task panicked")?
        .with_context(|| format!("failed to write certificate to {cert_display}"))?;
    Ok(())
}

/// Prints the certificate outcome: a JSON summary in `--json` mode, else the
/// path and (with `--print-cert`) the sanitized certificate; `--silent` prints nothing.
fn report_certificate(ctx: &RunContext<'_>, cert: &str, key_encrypted: bool) {
    if ctx.json && !ctx.silent {
        outln!(
            "{}",
            serde_json::json!({
                "command": "run",
                "action": "issued",
                "domains": ctx.domains,
                "cert_path": ctx.cert_output.display().to_string(),
                "key_path": ctx.key_output.display().to_string(),
                "key_encrypted": key_encrypted,
                "profile": ctx.profile,
            })
        );
    } else if !ctx.silent {
        outln!("Certificate saved to {}", ctx.cert_output.display());
        if ctx.print_cert {
            outln!("{}", sanitize::untrusted_certificate(cert));
        }
    } else {
        // Silent mode prints nothing.
    }
}

/// Runs the `--on-cert-issued` hook, if configured, with `ACME_DOMAINS`,
/// `ACME_CERT_PATH`, `ACME_KEY_PATH`, and `ACME_KEY_ENCRYPTED` in its
/// environment.
///
/// # Errors
///
/// Fails if the hook fails path validation (unless `--unsafe-hooks` downgrades
/// violations to warnings), cannot be spawned, times out, or exits non-zero.
// NOT cancel-safe: invokes a user hook with external side effects after the
// certificate/key have been written.
async fn run_cert_issued_hook(ctx: &RunContext<'_>, key_encrypted: bool) -> Result<()> {
    if let Some(script) = ctx.on_cert_issued {
        let domains_joined = ctx.domains.join(",");
        let cert_path = ctx.cert_output.display().to_string();
        let key_path = ctx.key_output.display().to_string();
        run_hook(
            script,
            &[
                ("ACME_DOMAINS", &domains_joined),
                ("ACME_CERT_PATH", &cert_path),
                ("ACME_KEY_PATH", &key_path),
                (
                    "ACME_KEY_ENCRYPTED",
                    if key_encrypted { "true" } else { "false" },
                ),
            ],
            ctx.cli.unsafe_hooks,
        )
        .await?;
    }
    Ok(())
}

/// Check both output paths before anything is ordered. A certificate that
/// cannot be saved is wasted and still counts against the CA's rate limits.
///
/// # Errors
///
/// Fails if `--reuse-key` resolves to the account key, if `--key-output`
/// resolves to the account key (unless `--reuse-key` resolves to that same
/// `--key-output` file, in which case the key target is skipped entirely), if
/// a target that will be written fails the `fs_secure` checks (system path,
/// symlinked key, directory, unwritable file, or uncreatable parent), or if
/// the blocking task panics.
// cancel-safe: at worst leaves an empty temporary file or a new directory.
pub(super) async fn check_outputs(ctx: &RunContext<'_>) -> Result<()> {
    if let Some(src) = ctx.reuse_key
        && paths_resolve_same(src, &ctx.cli.account_key).await
    {
        anyhow::bail!(
            "--reuse-key {} is the account key; choose another key",
            src.display()
        );
    }
    let keeps_key_file = match ctx.reuse_key {
        Some(src) => paths_resolve_same(src, ctx.key_output).await,
        None => false,
    };
    if !keeps_key_file && paths_resolve_same(&ctx.cli.account_key, ctx.key_output).await {
        anyhow::bail!(
            "--key-output {} is the account key; choose another path",
            ctx.key_output.display()
        );
    }
    let key = (!keeps_key_file).then(|| ctx.key_output.to_path_buf());
    let cert = ctx.cert_output.to_path_buf();
    task::spawn_blocking(move || {
        if let Some(target) = key {
            fs_secure::check_secret_target(&target).context("cannot write --key-output")?;
        }
        fs_secure::check_plain_target(&cert).context("cannot write --cert-output")
    })
    .await
    .context("output check task panicked")?
}

/// Whether `first` and `second` canonicalize to the same path, falling back to
/// exact `Path` equality when either canonicalization fails.
// cancel-safe: read-only canonicalize lookups, no side effects.
async fn paths_resolve_same(first: &Path, second: &Path) -> bool {
    match (canonicalize(first).await, canonicalize(second).await) {
        (Ok(ca), Ok(cb)) => ca == cb,
        _ => first == second,
    }
}
