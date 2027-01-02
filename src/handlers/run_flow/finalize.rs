//! Certificate finalize / poll / download phase.
//!
//! Builds the CSR, writes the (optionally encrypted) private key to a temporary
//! file, posts the CSR to `order.finalize`, polls until the order is `valid`,
//! downloads the certificate chain, and puts both files in place. Fires the
//! `--on-cert-issued` hook last. Once the CSR is sent, the private key is
//! deleted only if there is certainly no certificate for it.

use core::future::pending;
use std::path::Path;

use crate::defaults::polling;
use crate::fs_secure;
use crate::sanitize;
use anyhow::{Context as _, Result};
use tokio::task;
use tokio::time::sleep;
use tokio::time::timeout;
use tracing::info;

use crate::client::{AcmeClient, Submission};
use crate::csr::{
    build_csr_with_keypair, encrypt_private_key, generate_csr, load_keypair_from_pem_file,
};
use crate::outln;
use crate::password::Password;
use crate::path_guard;
use crate::public_key;
use crate::types::{Order, OrderStatus};

use super::super::run_hook;
use super::RunContext;
use super::claim::Claim;
use super::key_file::KeyFile;
use super::save;

/// Runs the finalize phase.
///
/// Builds the CSR, writes the new key to a temporary file, submits the CSR,
/// polls until the order is `valid`, downloads the certificate, puts both files
/// in place, releases the lock of `claim`, and runs the `--on-cert-issued`
/// hook.
///
/// The key is written before the CA issues the certificate, because a
/// certificate without its key is worthless. For the same reason, it is deleted
/// after an error only if there is certainly no certificate.
///
/// # Errors
///
/// Fails if CSR generation or loading `--reuse-key` fails, the password file
/// cannot be read, key encryption fails, the key cannot be written,
/// [`obtain_certificate`] fails, putting the files in place fails (after
/// attempting to restore the old pair), or the hook fails.
// NOT cancel-safe: generates CSR (off-runtime), submits to CA, polls until
// ready, downloads cert, writes cert + private key to disk, and invokes
// on_cert_issued hook. Drop between finalize POST and disk write would
// orphan the issued certificate (not retrievable without polling order).
// The phase helpers below are immediately awaited, never spawned or raced,
// so extracting them adds no cancellation point the inline awaits did not
// already have; the contract is that the caller must not drop `finalize`.
pub(super) async fn finalize(
    ctx: &RunContext<'_>,
    client: &mut AcmeClient,
    order: Order,
    order_url: &url::Url,
    claim: Claim,
) -> Result<()> {
    let Claim { key_file, lock } = claim;
    info!(
        "Step {}: Finalizing order",
        if ctx.pre_authorize { 5_i32 } else { 4_i32 }
    );
    let (csr_der, key_pem) = create_csr(ctx).await?;
    let password = key_password(ctx, key_file).await?;
    let (key_bytes, key_encrypted) = encode_key_bytes(key_pem, password).await?;
    let mut new_key = save::stage_key(ctx, key_file, key_bytes).await?;
    let manual = finish_by_hand(ctx, client.account_url(), order_url, new_key.path());
    let notice = format!(
        "The CSR may have been sent already. {manual}\n\
         If the run was already saving the files, the private key may be at {} instead. \
         Do not delete that file.",
        ctx.key_output.display()
    );
    if !new_key.protect(ctx, notice) {
        // Ctrl-C has deleted the key and is about to end the program.
        return pending().await;
    }
    let cert = match obtain_certificate(ctx, client, order, order_url, &csr_der).await {
        Ok(cert) => cert,
        Err(NoCertificate::Certain(error)) => {
            new_key.delete();
            return Err(error);
        }
        Err(NoCertificate::Unclear(error)) => {
            drop(new_key.keep());
            return Err(anyhow::anyhow!("{error:#}\n{manual}"));
        }
    };
    save::persist_pair(ctx, key_file, new_key, &cert, save::overwrite).await?;
    drop(lock);
    report_key_saved(ctx, key_file == KeyFile::Keep, key_encrypted);
    report_certificate(ctx, &cert.pem, key_encrypted);
    run_cert_issued_hook(ctx, key_encrypted).await?;

    Ok(())
}

/// Why there is no certificate after the CSR was created.
enum NoCertificate {
    /// The CA has not issued one and will not do so: it did not get the CSR,
    /// it refused the CSR, or the order is invalid.
    Certain(anyhow::Error),
    /// The CA may have issued one, or may still do so.
    Unclear(anyhow::Error),
}

/// Everything that is not known to be harmless is unclear.
impl From<anyhow::Error> for NoCertificate {
    fn from(error: anyhow::Error) -> Self {
        Self::Unclear(error)
    }
}

/// Submits the CSR to the order's `finalize` URL, polls until the order is
/// `valid`, downloads the certificate and checks it.
///
/// # Errors
///
/// Fails if the `finalize` request fails (transport error, non-success status,
/// or invalid response JSON), if polling fails (including an `invalid` order or
/// the 10-minute timeout), if the order has no certificate URL or downloading
/// fails, or if the download is not a certificate for the CSR's key.
// NOT cancel-safe: submits the CSR to the CA; dropping after the finalize POST
// can leave an issued order/certificate that this run will not poll/download/write.
async fn obtain_certificate(
    ctx: &RunContext<'_>,
    client: &mut AcmeClient,
    order: Order,
    order_url: &url::Url,
    csr_der: &[u8],
) -> Result<Issued, NoCertificate> {
    let csr_key = public_key::of_csr(csr_der).map_err(NoCertificate::Certain)?;
    let submitted = match client.finalize_order(&order.finalize, csr_der).await? {
        Submission::Accepted(submitted) => *submitted,
        Submission::Refused(error) => return Err(NoCertificate::Certain(error)),
    };
    if !ctx.json && !ctx.silent {
        outln!("Order status: {}", submitted.status);
    }
    let issued = poll_until_issued(ctx, client, submitted, order_url).await?;
    let cert = download_certificate(ctx, client, issued).await?;
    public_key::check_download(&cert.pem, Some(&csr_key))?;
    Ok(cert)
}

/// Generates a fresh key pair (or loads `--reuse-key`) and a CSR for it.
/// Returns the CSR and the private key.
///
/// # Errors
///
/// Fails if the `--reuse-key` file cannot be read or parsed, CSR generation
/// fails, or the blocking CSR task panics.
// cancel-safe: at worst a new key that nobody has used is lost.
async fn create_csr(ctx: &RunContext<'_>) -> Result<(Vec<u8>, zeroize::Zeroizing<String>)> {
    // CSR generation involves RSA/ECDSA keygen (hundreds of ms for RSA-4096),
    // so it MUST run on the blocking pool, not the async runtime.
    let domains_for_csr = ctx.domains.clone();
    let cert_key_alg = ctx.cert_key_alg;
    let reuse_key_path = ctx.reuse_key.map(Path::to_path_buf);
    task::spawn_blocking(move || {
        if let Some(path) = reuse_key_path {
            let kp = load_keypair_from_pem_file(&path)?;
            build_csr_with_keypair(&domains_for_csr, &kp)
        } else {
            generate_csr(&domains_for_csr, cert_key_alg)
        }
    })
    .await
    .context("CSR generation task panicked")?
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
) -> Result<Order, NoCertificate> {
    info!(
        "Step {}: Waiting for certificate issuance",
        if ctx.pre_authorize { 6_i32 } else { 5_i32 }
    );
    let poll_timeout = polling::ORDER_POLL_TIMEOUT;
    let issued = timeout(poll_timeout, async {
        while order.status != OrderStatus::Valid {
            if order.status == OrderStatus::Invalid {
                let error = anyhow::anyhow!("order became invalid");
                return Err(NoCertificate::Certain(error));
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
        Ok(order)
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
#[derive(Clone)]
pub(super) struct Issued {
    /// The PEM-encoded certificate chain returned by the CA.
    pub pem: String,
    /// The shell command that downloads the certificate again with `download-cert`.
    pub recovery: String,
    /// Where the CA serves the certificate.
    pub url: url::Url,
}

/// Quote `value` for a POSIX shell. The certificate URL comes from the server.
pub(super) fn shell_quote(value: &str) -> String {
    format!("'{}'", value.replace('\'', r"'\''"))
}

/// How to finish an order by hand after its CSR was sent. `new_key` is the
/// temporary file with the private key, unless a key is reused.
fn finish_by_hand(
    ctx: &RunContext<'_>,
    account_url: Option<&str>,
    order_url: &url::Url,
    new_key: Option<&Path>,
) -> String {
    let program = own_command(ctx, account_url);
    let order = shell_quote(order_url.as_str());
    let download = recovery_command(ctx, account_url, "CERTIFICATE_URL");
    let key = new_key.unwrap_or(ctx.key_output).display();
    let mut text = format!(
        "The CA may have issued a certificate, so nothing was deleted:\n  \
         its private key: {key}\n  \
         order URL: {order_url}\n\
         To finish by hand, ask for the state of the order:\n  \
         {program} poll-order {order}\n\
         If it is valid, put the certificate URL from the answer into this command:\n  \
         {download}"
    );
    if let Some(path) = new_key {
        let from = shell_quote(&path.display().to_string());
        let to = shell_quote(&ctx.key_output.display().to_string());
        text.push_str(
            &format_args!(
                " &&\n  mv {from} {to}\n\
                 If it is invalid, or if you have a new certificate from another run, delete \
                 the private key named above."
            )
            .to_string(),
        );
    }
    text.push_str("\nAdd any other global options that you normally use to both commands.");
    text
}

/// This program with the global options for the same account.
fn own_command(ctx: &RunContext<'_>, account_url: Option<&str>) -> String {
    let mut command = format!(
        "acme-client-rs --directory {} --account-key {}",
        shell_quote(&ctx.cli.directory),
        shell_quote(&ctx.cli.account_key.display().to_string()),
    );
    if let Some(url) = account_url {
        command.push_str(" --account-url ");
        command.push_str(&shell_quote(url));
    }
    command
}

/// The `download-cert` command for a certificate that could not be saved.
pub(super) fn recovery_command(
    ctx: &RunContext<'_>,
    account_url: Option<&str>,
    cert_url: &str,
) -> String {
    let mut command = own_command(ctx, account_url);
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
        url: cert_url,
    })
}

/// The password for the new private key, or `None` if none was given or the
/// key file is kept as it is.
///
/// # Errors
///
/// Fails if the `--key-password-file` cannot be read.
// NOT cancel-safe: see `PasswordFiles::resolve`.
async fn key_password(ctx: &RunContext<'_>, key_file: KeyFile) -> Result<Option<Password>> {
    if key_file == KeyFile::Keep {
        return Ok(None);
    }
    ctx.cli
        .password_files
        .resolve("--key-password", ctx.key_password, ctx.key_password_file)
        .await
}

/// Encrypts the PEM private key with `password` when given, returning the key
/// bytes and whether the key is encrypted.
///
/// # Errors
///
/// Fails if encrypting the key fails or the blocking encryption task panics.
// cancel-safe: only computes.
async fn encode_key_bytes(
    key_pem: zeroize::Zeroizing<String>,
    password: Option<Password>,
) -> Result<(zeroize::Zeroizing<Vec<u8>>, bool)> {
    let key_encrypted = password.is_some();
    let key_bytes: zeroize::Zeroizing<Vec<u8>> = if let Some(secret) = password {
        let key_pem_owned = key_pem;
        let encrypted = task::spawn_blocking(move || {
            encrypt_private_key(&key_pem_owned, secret.expose()).map(String::into_bytes)
        })
        .await
        .context("scrypt encryption task panicked")??;
        zeroize::Zeroizing::new(encrypted)
    } else {
        zeroize::Zeroizing::new(key_pem.as_bytes().to_vec())
    };
    Ok((key_bytes, key_encrypted))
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

/// Check the key password, both output paths and the free space for them before
/// anything is ordered. A certificate that cannot be saved is wasted and still
/// counts against the CA's rate limits.
///
/// # Errors
///
/// Fails if `--reuse-key` is the account key, if a new key file is to be
/// written and its password is blank or cannot be read, if a target that will be written fails the `fs_secure` checks (system path,
/// symlinked key, key that is a mount point, directory, unwritable file, or
/// uncreatable parent, or no free space), or if the blocking task panics.
// cancel-safe: at worst leaves a temporary file or a new directory.
pub(super) async fn check_outputs(ctx: &RunContext<'_>, key_file: KeyFile) -> Result<()> {
    if let Some(src) = ctx.reuse_key
        && path_guard::is_same_file(src, &ctx.cli.account_key).await?
    {
        anyhow::bail!(
            "--reuse-key {} is the account key; choose another key",
            src.display()
        );
    }
    let keeps_key_file = key_file == KeyFile::Keep;
    if keeps_key_file && (ctx.key_password.is_some() || ctx.key_password_file.is_some()) {
        tracing::warn!(
            "private key {} is not protected by a password: the file of a reused key is kept \
             as it is, and the given password is ignored",
            ctx.key_output.display()
        );
    }
    if let Some(password) = key_password(ctx, key_file).await? {
        password.refuse_blank()?;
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
