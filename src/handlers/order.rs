//! Order and authorization subcommands (order, list-profiles, get-authz,
//! respond-challenge, finalize, poll-order, download-cert).

use crate::client;
use crate::client::{NetFlags, Submission};
use crate::fs_secure;
use crate::fs_secure::Overwrite;
use crate::path_guard;
use crate::public_key;
use crate::types::Directory;
use alloc::collections::BTreeMap;
use std::path::Path;
use tokio::fs;
use tokio::task;

use anyhow::{Context as _, Result};

use crate::cli::{CertKeyAlgorithm, Cli};
use crate::csr::{encrypt_private_key, generate_csr};
use crate::handlers::run_flow::lock_key_file;
use crate::sanitize::{untrusted_block, untrusted_inline};
use crate::types::Identifier;
use crate::{build_client, outln};

/// Creates a new ACME order for `domains`, optionally under a named profile, and prints the order URL, status, finalize URL, and authorizations.
///
/// When `profile` is given and the directory advertises profiles that do not include it, a warning is logged; the order is still submitted.
///
/// # Errors
///
/// Fails if `build_client` fails (invalid directory URL, account key/password loading, HTTP client setup, directory fetch/parse or advertised URLs, or invalid `--account-url`), if any domain is not a valid DNS or IP identifier, or if `new_order` fails (transport, CA rejection, missing or invalid `Location` header, or invalid order JSON).
// NOT cancel-safe: calls `new_order`, which creates a rate-limit-consuming
// order on the CA. Cancellation cannot undo it; the order is only recoverable
// by listing the account's orders.
pub(crate) async fn cmd_order(
    cli: &Cli,
    domains: Vec<String>,
    profile: Option<String>,
) -> Result<()> {
    let mut client = build_client(cli).await?;
    // Validate profile against advertised list (draft-ietf-acme-profiles-01 §4)
    if let Some(name) = &profile
        && let Some(available) = client.available_profiles()
        && !available.contains_key(name)
    {
        tracing::warn!(
            "Profile {name:?} is not advertised by the server (available: {})",
            super::advertised_profile_names(available)
        );
    }
    let ids: Vec<Identifier> = domains
        .iter()
        .map(|domain| Identifier::from_str_auto(domain))
        .collect::<Result<Vec<_>>>()?;
    let (order, order_url) = client.new_order(ids, profile).await?;
    super::emit_result(
        cli,
        || {
            serde_json::json!({
                "command": "order",
                "order_url": order_url,
                "status": format!("{}", order.status),
                "finalize_url": order.finalize,
                "authorizations": order.authorizations,
                "profile": order.profile,
            })
        },
        || {
            outln!("Order URL:    {order_url}");
            outln!("Status:       {}", order.status);
            if let Some(name) = &order.profile {
                outln!("Profile:      {}", untrusted_inline(name));
            }
            outln!("Finalize URL: {}", order.finalize);
            for url in &order.authorizations {
                outln!("  authz: {url}");
            }
        },
    );
    Ok(())
}

/// Fetches the ACME directory and prints the certificate profiles advertised in `meta.profiles`.
///
/// Emits a notice in text mode (and `profiles: null` in JSON) when the directory does not advertise profiles.
///
/// # Errors
///
/// Fails if the directory URL is rejected, the HTTP client cannot be built, the directory GET fails or returns a non-success status, or the directory body does not parse as an ACME directory.
// cancel-safe: single HTTP GET to list profiles; pure read.
pub(crate) async fn cmd_list_profiles(cli: &Cli) -> Result<()> {
    let (tls, net) = client::policies_from_cli_flags(NetFlags {
        insecure: cli.insecure,
        allow_private_network: cli.allow_private_network,
    });

    client::validate_directory_url(&cli.directory, tls, net)?;
    let http = client::build_http_client(tls, cli.connect_timeout, net)?;
    let resp = http
        .get(&cli.directory)
        .send()
        .await
        .context("failed to fetch ACME directory")?;
    if !resp.status().is_success() {
        let body = resp.bytes().await.unwrap_or_default();
        anyhow::bail!("ACME directory request failed: {}", untrusted_block(&body));
    }
    let dir: Directory = resp.json().await.context("failed to parse directory")?;
    let profiles = dir.meta.as_ref().and_then(|meta| meta.profiles.as_ref());
    match profiles {
        Some(advertised) => super::emit_result(
            cli,
            || serde_json::json!({ "command": "list-profiles", "profiles": advertised }),
            || {
                outln!("Available certificate profiles:");
                let sorted: BTreeMap<_, _> = advertised.iter().collect();
                for (name, description) in sorted {
                    outln!(
                        "  {}: {}",
                        untrusted_inline(name),
                        untrusted_inline(description)
                    );
                }
            },
        ),
        None => super::emit_result(
            cli,
            || serde_json::json!({ "command": "list-profiles", "profiles": null }),
            || outln!("Server does not advertise any profiles."),
        ),
    }
    Ok(())
}

/// Fetches the authorization at `url` and prints its identifier, status, and challenges.
///
/// # Errors
///
/// Fails if URL validation or parsing fails, if `build_client` fails, or if `get_authorization` fails (transport, CA rejection, or a body that does not parse as a valid authorization, including an invalid identifier).
// NOT cancel-safe: signed POST-as-GET consumes a nonce; cancellation mid-flight
// leaks it. Authorization state itself is read-only, so retry is safe.
pub(crate) async fn cmd_get_authz(cli: &Cli, url: &str) -> Result<()> {
    let (tls, net) = client::policies_from_cli_flags(NetFlags {
        insecure: cli.insecure,
        allow_private_network: cli.allow_private_network,
    });

    client::validate_acme_url(url, tls, net)?;
    let target: url::Url = url
        .parse()
        .with_context(|| format!("not a valid URL: {url}"))?;
    let mut client = build_client(cli).await?;
    let authz = client.get_authorization(&target).await?;
    super::emit_result(
        cli,
        || {
            serde_json::json!({
                "command": "get-authz",
                "identifier": authz.identifier.value_str(),
                "identifier_type": authz.identifier.type_str(),
                "status": format!("{}", authz.status),
                "challenges": authz.challenges.iter().map(|ch| serde_json::json!({
                    "type": ch.challenge_type,
                    "status": format!("{}", ch.status),
                    "url": ch.url,
                    "token": ch.token,
                })).collect::<Vec<_>>(),
            })
        },
        || {
            outln!(
                "Identifier: {} ({})",
                authz.identifier.value_str(),
                authz.identifier.type_str()
            );
            outln!("Status:     {}", authz.status);
            for ch in &authz.challenges {
                outln!("  {} [{}] url={}", ch.challenge_type, ch.status, ch.url);
                if let Some(token) = &ch.token {
                    outln!("    token: {token}");
                }
            }
        },
    );
    Ok(())
}

/// Tells the CA that the challenge at `url` is ready and prints the returned challenge status.
///
/// # Errors
///
/// Fails if URL validation or parsing fails, if `build_client` fails, or if `respond_to_challenge` fails (transport, CA rejection, or an unparseable body).
// NOT cancel-safe: signals CA to validate. Drop after POST cannot recall
// the request — CA may proceed with validation regardless.
pub(crate) async fn cmd_respond_challenge(cli: &Cli, url: &str) -> Result<()> {
    let (tls, net) = client::policies_from_cli_flags(NetFlags {
        insecure: cli.insecure,
        allow_private_network: cli.allow_private_network,
    });

    client::validate_acme_url(url, tls, net)?;
    let target: url::Url = url
        .parse()
        .with_context(|| format!("not a valid URL: {url}"))?;
    let mut client = build_client(cli).await?;
    let ch = client.respond_to_challenge(&target).await?;
    super::emit_result(
        cli,
        || serde_json::json!({ "command": "respond-challenge", "status": format!("{}", ch.status) }),
        || outln!("Challenge status: {}", ch.status),
    );
    Ok(())
}

/// Generates a CSR key for `domains`, saves the private key to `key_output`, and submits the CSR to `finalize_url`.
///
/// The key is encrypted when `key_password` is given (it takes precedence over `key_password_file`) or `key_password_file` is given; `force` permits overwriting an existing regular key file (a symlink is still refused).
///
/// # Errors
///
/// Fails if URL validation or parsing fails, any domain is invalid, `key_output` is the account key or refused by the path guard, the password is blank or its file cannot be read, another run holds the lock for `key_output`, `build_client` fails, CSR generation or encryption fails or panics in a blocking task, the key write fails (including an existing file without `force`, or a symlink even with `force`) or its blocking task panics, or the finalize request fails (transport or CA rejection) or its response is invalid JSON.
#[expect(
    clippy::too_many_arguments,
    reason = "one argument per command-line option"
)]
// NOT cancel-safe: generates key off-runtime, submits CSR, writes private
// key to disk. Drop between key-write and CSR submission orphans key file;
// drop between submission and exit means caller loses the order URL.
pub(crate) async fn cmd_finalize(
    cli: &Cli,
    finalize_url: &str,
    domains: &[String],
    cert_key_alg: CertKeyAlgorithm,
    key_output: &Path,
    key_password: Option<&secrecy::SecretString>,
    key_password_file: Option<&Path>,
    force: bool,
) -> Result<()> {
    let (tls, net) = client::policies_from_cli_flags(NetFlags {
        insecure: cli.insecure,
        allow_private_network: cli.allow_private_network,
    });

    client::validate_acme_url(finalize_url, tls, net)?;
    let target: url::Url = finalize_url
        .parse()
        .with_context(|| format!("not a valid URL: {finalize_url}"))?;
    let normalized: Vec<String> = domains
        .iter()
        .map(|domain| Identifier::from_str_auto(domain).map(|id| id.value_str().into_owned()))
        .collect::<Result<Vec<_>>>()?;
    path_guard::check_distinct(&cli.account_key, &[("--key-output", key_output)]).await?;
    let password = cli
        .password_files
        .resolve("--key-password", key_password, key_password_file)
        .await?;
    if let Some(given) = &password {
        given.refuse_blank()?;
    }
    path_guard::check(key_output).await?;
    let lock = lock_key_file(key_output).await?;
    let mut client = build_client(cli).await?;
    let domains_for_csr = normalized.clone();
    let (csr_der, key_pem) =
        task::spawn_blocking(move || generate_csr(&domains_for_csr, cert_key_alg))
            .await
            .context("CSR generation task panicked")??;

    let key_encrypted = password.is_some();
    let key_bytes: zeroize::Zeroizing<Vec<u8>> = if let Some(secret) = password {
        let key_pem_owned = key_pem;
        let encrypted =
            task::spawn_blocking(move || encrypt_private_key(&key_pem_owned, secret.expose()))
                .await
                .context("scrypt encryption task panicked")??;
        zeroize::Zeroizing::new(encrypted.into_bytes())
    } else {
        zeroize::Zeroizing::new(key_pem.as_bytes().to_vec())
    };
    let key_output_owned = key_output.to_path_buf();
    let key_display = key_output.display().to_string();
    task::spawn_blocking(move || {
        fs_secure::write_secret_file(
            &key_output_owned,
            &key_bytes,
            if force {
                Overwrite::Allow
            } else {
                Overwrite::Forbid
            },
        )
    })
    .await
    .context("write_secret_file task panicked")?
    .with_context(|| format!("failed to write private key to {key_display}"))?;

    let order = match client.finalize_order(&target, &csr_der).await? {
        Submission::Accepted(order) => order,
        Submission::Refused(error) => return Err(error),
    };
    drop(lock);
    super::emit_result(
        cli,
        || {
            serde_json::json!({
                "command": "finalize",
                "status": format!("{}", order.status),
                "certificate_url": order.certificate,
                "key_path": key_output.display().to_string(),
                "key_encrypted": key_encrypted,
            })
        },
        || {
            if key_encrypted {
                outln!("Private key saved to {} (encrypted)", key_output.display());
            } else {
                outln!("Private key saved to {}", key_output.display());
            }
            outln!("Order status: {}", order.status);
            if let Some(cert_url) = &order.certificate {
                outln!("Certificate URL: {cert_url}");
            }
        },
    );
    Ok(())
}

/// Fetches the order at `url` and prints its status and certificate URL, if issued.
///
/// # Errors
///
/// Fails if URL validation or parsing fails, if `build_client` fails, or if `poll_order` fails (transport, CA rejection, or an unparseable body).
// NOT cancel-safe: signed POST-as-GET consumes a nonce; cancellation mid-flight
// leaks it. Order state itself is read-only, so retry is safe.
pub(crate) async fn cmd_poll_order(cli: &Cli, url: &str) -> Result<()> {
    let (tls, net) = client::policies_from_cli_flags(NetFlags {
        insecure: cli.insecure,
        allow_private_network: cli.allow_private_network,
    });

    client::validate_acme_url(url, tls, net)?;
    let target: url::Url = url
        .parse()
        .with_context(|| format!("not a valid URL: {url}"))?;
    let mut client = build_client(cli).await?;
    let order = client.poll_order(&target).await?;
    super::emit_result(
        cli,
        || {
            serde_json::json!({
                "command": "poll-order",
                "status": format!("{}", order.status),
                "certificate_url": order.certificate,
            })
        },
        || {
            outln!("Order status: {}", order.status);
            if let Some(cert_url) = &order.certificate {
                outln!("Certificate URL: {cert_url}");
            }
        },
    );
    Ok(())
}

/// Downloads the issued certificate chain from `url` and writes it to `output`.
///
/// # Errors
///
/// Fails if the path guard refuses `output` or its check task panics, `output` is the account key, URL validation or parsing fails, `build_client` fails, `download_certificate` fails (transport, CA rejection, or non-UTF-8 body), the download is not a certificate, or writing `output` fails.
// NOT cancel-safe: downloads certificate then writes to disk. Drop between
// download and write loses the issued cert (re-download possible only if
// the URL is preserved externally).
pub(crate) async fn cmd_download_cert(cli: &Cli, url: &str, output: &Path) -> Result<()> {
    path_guard::check(output).await?;
    path_guard::check_distinct(&cli.account_key, &[("--output", output)]).await?;
    let (tls, net) = client::policies_from_cli_flags(NetFlags {
        insecure: cli.insecure,
        allow_private_network: cli.allow_private_network,
    });

    client::validate_acme_url(url, tls, net)?;
    let target: url::Url = url
        .parse()
        .with_context(|| format!("not a valid URL: {url}"))?;
    let mut client = build_client(cli).await?;
    let cert = client.download_certificate(&target).await?;
    public_key::check_download(&cert, None)?;
    fs::write(output, &cert)
        .await
        .with_context(|| format!("failed to write certificate to {}", output.display()))?;
    super::emit_result(
        cli,
        || serde_json::json!({ "command": "download-cert", "path": output.display().to_string() }),
        || outln!("Certificate saved to {}", output.display()),
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    #![expect(
        clippy::missing_errors_doc,
        clippy::missing_panics_doc,
        clippy::panic_in_result_fn,
        reason = "a test fails by panicking and has no published docs"
    )]
    use super::cmd_list_profiles;
    use crate::cli::Cli;
    use crate::output;
    use crate::test_support::{Route, spawn_mock};
    use tokio::net::TcpListener;

    /// Directory whose profile description carries the exact payload that
    /// reached a real terminal in the E1 audit repro.
    fn hostile_directory(port: u16) -> Vec<u8> {
        let base = format!("http://127.0.0.1:{port}");
        serde_json::to_vec(&serde_json::json!({
            "newNonce": format!("{base}/n"),
            "newAccount": format!("{base}/a"),
            "newOrder": format!("{base}/o"),
            "revokeCert": format!("{base}/r"),
            "keyChange": format!("{base}/k"),
            "meta": { "profiles": { "tlsserver": "\u{1b}[2J\u{1b}[31mSPOOFED\u{1b}[0m\rOVERWRITE\u{7}" } },
        }))
        .unwrap_or_default()
    }

    // The end-to-end E1 lock: previously only provable by running the binary
    // by hand, because `outln!` wrote straight to the process stdout.
    #[tokio::test]
    async fn e1_list_profiles_scrubs_hostile_directory_text() -> anyhow::Result<()> {
        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let port = listener.local_addr()?.port();
        drop(spawn_mock(
            listener,
            vec![Route {
                method: "GET",
                path_prefix: "/directory",
                status_line: "HTTP/1.1 200 OK",
                extra_headers: vec![("content-type".into(), "application/json".into())],
                body: hostile_directory(port),
            }],
        ));

        let directory = format!("http://127.0.0.1:{port}/directory");
        let cli = <Cli as clap::Parser>::try_parse_from([
            "acme-client-rs",
            "--insecure",
            "--directory",
            &directory,
            "list-profiles",
        ])?;

        let (result, out) = output::capture_async(async || cmd_list_profiles(&cli).await).await;
        result?;

        assert!(
            !out.bytes()
                .any(|byte| (byte < 0x20 && byte != b'\n') || byte == 0x7f),
            "no terminal-steering byte may reach stdout: {out:?}"
        );
        assert!(out.contains("SPOOFED"), "printable text survives: {out:?}");
        assert!(
            out.contains("tlsserver"),
            "the profile is still listed: {out:?}"
        );
        Ok(())
    }
}
