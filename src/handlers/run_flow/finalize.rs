//! Certificate finalize / poll / download phase.
//!
//! Builds the CSR, posts it to `order.finalize`, polls until the order is
//! `valid`, downloads the certificate chain, and writes the certificate +
//! (optionally encrypted) private key to disk. Fires the `--on-cert-issued`
//! hook last.

use anyhow::{Context as _, Result};
use tracing::info;

use crate::client::AcmeClient;
use crate::csr::{
    build_csr_with_keypair, encrypt_private_key, generate_csr, load_keypair_from_pem_file,
};
use crate::outln;
use crate::types::{Order, OrderStatus};

use super::super::run_hook;
use super::RunContext;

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
    let (order, key_pem) = submit_csr(ctx, client, order).await?;
    let order = poll_until_issued(ctx, client, order, order_url).await?;
    let cert = download_certificate(ctx, client, order).await?;
    let password = resolve_key_password(ctx).await?;
    let (key_bytes, key_encrypted) = encode_key_bytes(key_pem, password).await?;
    let skip_key_write =
        persist_pair(ctx, key_bytes, &cert, |path, pem| std::fs::write(path, pem)).await?;
    report_key_saved(ctx, skip_key_write, key_encrypted);
    report_certificate(ctx, &cert.pem, key_encrypted);
    run_cert_issued_hook(ctx, key_encrypted).await?;

    Ok(())
}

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
    let reuse_key_path = ctx.reuse_key.map(std::path::Path::to_path_buf);
    let (csr_der, key_pem) = tokio::task::spawn_blocking(move || {
        if let Some(path) = reuse_key_path {
            let kp = load_keypair_from_pem_file(&path)?;
            build_csr_with_keypair(&domains_for_csr, &kp)
        } else {
            generate_csr(&domains_for_csr, cert_key_alg)
        }
    })
    .await
    .context("CSR generation task panicked")??;
    let order = client.finalize_order(&order.finalize, &csr_der).await?;
    if !ctx.json && !ctx.silent {
        outln!("Order status: {}", order.status);
    }
    Ok((order, key_pem))
}

// NOT cancel-safe: after finalize POST, polling is required to reach and
// retrieve the issued certificate; dropping here can orphan this run's cert.
async fn poll_until_issued(
    ctx: &RunContext<'_>,
    client: &mut AcmeClient,
    order: Order,
    order_url: &url::Url,
) -> Result<Order> {
    info!(
        "Step {}: Waiting for certificate issuance",
        if ctx.pre_authorize { 6_i32 } else { 5_i32 }
    );
    let poll_timeout = crate::defaults::polling::ORDER_POLL_TIMEOUT;
    let order = tokio::time::timeout(poll_timeout, async {
        let mut order = order;
        while order.status != OrderStatus::Valid {
            if order.status == OrderStatus::Invalid {
                anyhow::bail!("order became invalid");
            }
            let default_sleep = crate::defaults::polling::ACME_RESOURCE_POLL;
            let (next_order, retry_after) = client.poll_order_with_retry_after(order_url).await?;
            order = next_order;
            if !ctx.json && !ctx.silent {
                outln!("  Order status: {}", order.status);
            }
            if order.status == OrderStatus::Valid {
                break;
            }
            let sleep_for = retry_after.map_or(default_sleep, |d| {
                d.min(crate::defaults::polling::ACME_RESOURCE_POLL_MAX)
            });
            tokio::time::sleep(sleep_for).await;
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
    Ok(order)
}

/// The issued certificate, and the command that downloads it again.
pub(super) struct Issued {
    pub(super) pem: String,
    pub(super) recovery: String,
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

// cancel-safe: only consumes an in-memory CLI password synchronously or reads
// the password file; it does not modify external state.
async fn resolve_key_password(ctx: &mut RunContext<'_>) -> Result<Option<secrecy::SecretString>> {
    if let Some(pw) = ctx.key_password.take() {
        return Ok(Some(pw));
    }
    let Some(path) = ctx.key_password_file else {
        return Ok(None);
    };
    crate::fs_secure::warn_if_world_readable_async(path, "password").await;
    let content = zeroize::Zeroizing::new(
        tokio::fs::read_to_string(path)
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

// NOT cancel-safe: runs inside the finalized issuance tail before private-key
// persistence; cancellation can leave the issued cert/key pair incomplete.
async fn encode_key_bytes(
    key_pem: zeroize::Zeroizing<String>,
    password: Option<secrecy::SecretString>,
) -> Result<(zeroize::Zeroizing<Vec<u8>>, bool)> {
    let key_encrypted = password.is_some();
    let key_bytes: zeroize::Zeroizing<Vec<u8>> = if let Some(password) = password {
        let key_pem_owned = key_pem;
        let encrypted = tokio::task::spawn_blocking(move || {
            use secrecy::ExposeSecret as _;
            encrypt_private_key(&key_pem_owned, password.expose_secret()).map(String::into_bytes)
        })
        .await
        .context("scrypt encryption task panicked")??;
        zeroize::Zeroizing::new(encrypted)
    } else {
        zeroize::Zeroizing::new(key_pem.as_bytes().to_vec())
    };
    Ok((key_bytes, key_encrypted))
}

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
        tokio::task::spawn_blocking(move || {
            crate::fs_secure::ensure_secret_perms(&key_output_owned)
        })
        .await
        .context("ensure_secret_perms task panicked")?
        .with_context(|| format!("failed to re-assert 0600 on {key_display}"))?;
    } else {
        let overwrite = if ctx.force || ctx.replacing_existing {
            crate::fs_secure::Overwrite::Allow
        } else {
            crate::fs_secure::Overwrite::Forbid
        };
        tokio::task::spawn_blocking(move || {
            crate::fs_secure::write_secret_file(&key_output_owned, &key_bytes, overwrite)
        })
        .await
        .context("write_secret_file task panicked")?
        .with_context(|| format!("failed to write private key to {key_display}"))?;
    }
    Ok(skip_key_write)
}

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
type CertWriter = fn(&std::path::Path, &[u8]) -> std::io::Result<()>;

/// Write the key, then the certificate. Returns whether the key file was kept
/// as it is (`--reuse-key`).
///
/// The order matters: after a crash between the two, the old certificate is
/// still due and the next run repairs the pair. The other way round, a fresh
/// certificate without its key would make later runs skip.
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
    if let Some(old_pair) = old_pair {
        match restore_old_pair(ctx, old_pair, skip_key_write).await {
            Ok(()) => return Err(err.context("the old certificate and key were restored")),
            Err(e) => tracing::warn!("Could not restore the old certificate and key: {e:#}"),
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

struct OldPair {
    cert: Vec<u8>,
    key: zeroize::Zeroizing<Vec<u8>>,
}

/// The certificate and key on disk, or `None` unless both are regular files.
// cancel-safe: only reads.
async fn read_old_pair(ctx: &RunContext<'_>) -> Result<Option<OldPair>> {
    let cert_path = ctx.cert_output.to_path_buf();
    let key_path = ctx.key_output.to_path_buf();
    tokio::task::spawn_blocking(move || {
        if !cert_path.is_file() || !key_path.is_file() {
            return None;
        }
        Some(OldPair {
            cert: std::fs::read(&cert_path).ok()?,
            key: zeroize::Zeroizing::new(std::fs::read(&key_path).ok()?),
        })
    })
    .await
    .context("old certificate read task panicked")
}

/// Put the old pair back. The certificate goes first: if even that fails, the
/// new key must stay, because only it fits the certificate the CA issued.
// NOT cancel-safe: dropping between the two writes leaves a mismatched pair.
async fn restore_old_pair(
    ctx: &RunContext<'_>,
    old_pair: OldPair,
    key_unchanged: bool,
) -> Result<()> {
    let cert_path = ctx.cert_output.to_path_buf();
    let key_path = ctx.key_output.to_path_buf();
    tokio::task::spawn_blocking(move || {
        std::fs::write(&cert_path, &old_pair.cert)
            .with_context(|| format!("failed to write {}", cert_path.display()))?;
        if key_unchanged {
            return Ok(());
        }
        crate::fs_secure::write_secret_file(
            &key_path,
            &old_pair.key,
            crate::fs_secure::Overwrite::Allow,
        )
    })
    .await
    .context("restore task panicked")?
}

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
    tokio::task::spawn_blocking(move || write_cert(&cert_output_owned, &cert_bytes))
        .await
        .context("certificate write task panicked")?
        .with_context(|| format!("failed to write certificate to {cert_display}"))?;
    Ok(())
}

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
            outln!("{}", crate::sanitize::untrusted_certificate(cert));
        }
    }
}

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
// cancel-safe: at worst leaves an empty temporary file or a new directory.
pub(super) async fn check_outputs(ctx: &RunContext<'_>) -> Result<()> {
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
    tokio::task::spawn_blocking(move || {
        if let Some(key) = key {
            crate::fs_secure::check_secret_target(&key).context("cannot write --key-output")?;
        }
        crate::fs_secure::check_plain_target(&cert).context("cannot write --cert-output")
    })
    .await
    .context("output check task panicked")?
}

// cancel-safe: read-only canonicalize lookups, no side effects.
async fn paths_resolve_same(a: &std::path::Path, b: &std::path::Path) -> bool {
    match (
        tokio::fs::canonicalize(a).await,
        tokio::fs::canonicalize(b).await,
    ) {
        (Ok(ca), Ok(cb)) => ca == cb,
        _ => a == b,
    }
}
