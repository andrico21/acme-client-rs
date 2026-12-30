//! Challenge-helper subcommands (serve-http-01, show-dns-01, show-dns-persist-01, pre-authorize).

use crate::challenge;
use crate::challenge::dns_persist01;
use crate::challenge::dns01;
use crate::challenge::http01;
use crate::client;
use crate::output;
use crate::types::ChallengeToken;
use crate::types::ChallengeType;
use crate::types::DnsName;
use anyhow::{Context as _, Result};
use std::path::Path;
use tokio::signal;
use tokio::task;

use crate::account_key::{load_account_key_with_password, resolve_account_key_password};
use crate::cli::Cli;
use crate::types::Identifier;
use crate::{build_client, outln};

use super::check_wildcard_compatible;
/// Serves an HTTP-01 challenge, either from a standalone listener or by
/// writing a webroot file for an existing web server.
///
/// With `challenge_dir` set, writes the key authorization to
/// `<dir>/.well-known/acme-challenge/<token>`, waits for Enter (or Ctrl-C when
/// silent or stdout is dead), then removes the file (best-effort); otherwise
/// binds `0.0.0.0:port` and serves concurrent probes until cancelled.
///
/// # Errors
///
/// Fails if the password or key file cannot be read or decrypted, the key
/// authorization cannot be computed, the challenge file cannot be created or
/// written, `wait_for_enter` sees a closed stdout, or binding/listening on
/// `port` fails (e.g. in use or privileged).
// NOT cancel-safe: binds TCP listener and serves a single challenge
// response, or writes a challenge file via a detached `spawn_blocking`
// task. Drop releases the listener (CA poll will then fail), and a drop
// between the write `spawn_blocking` await and the cleanup leaves the
// challenge file on disk.
pub(crate) async fn cmd_serve_http01(
    cli: &Cli,
    token: &ChallengeToken,
    port: u16,
    challenge_dir: Option<&Path>,
) -> Result<()> {
    let pw = resolve_account_key_password(
        cli.account_key_password
            .as_ref()
            .map(secrecy::ExposeSecret::expose_secret),
        cli.account_key_password_file.as_deref(),
    )
    .await?;
    let key = load_account_key_with_password(
        &cli.account_key,
        pw.as_ref().map(secrecy::ExposeSecret::expose_secret),
    )
    .await?;
    if let Some(dir) = challenge_dir {
        let auth = http01::response_body(token, &key)?;
        let file = http01::challenge_file_path(dir, token);
        let write_path = file.clone();
        task::spawn_blocking(move || http01::write_challenge_file_blocking(&write_path, &auth))
            .await
            .context("write_challenge_file task panicked")??;
        super::emit_result(
            cli,
            || {
                serde_json::json!({
                    "command": "serve-http-01",
                    "mode": "challenge-dir",
                    "path": file.display().to_string(),
                })
            },
            || outln!("Challenge file written to {}", file.display()),
        );
        // Keep serving until shutdown regardless of --silent: the challenge
        // file must outlive the wait or the CA cannot validate. Gate only the
        // interactive prompt on output suppression.
        // A dead stdout is handled like --silent rather than as an error: the
        // challenge file must keep existing for the CA to validate, so killing
        // the server would be worse than waiting. Ctrl-C remains the exit.
        if output::is_silent() || output::stdout_dead() {
            let _unused = signal::ctrl_c().await;
        } else {
            outln!("Press Enter after validation to clean up...");
            super::wait_for_enter().await?;
        }
        let file_for_cleanup = file.clone();
        let _unused = task::spawn_blocking(move || {
            http01::cleanup_challenge_file(&file_for_cleanup);
        })
        .await;
        Ok(())
    } else {
        http01::serve(token, &key, port).await
    }
}

/// Prints the DNS-01 TXT record name and value for `domain` and `token`.
///
/// The record name is `_acme-challenge.<domain>` (with a leading `*.`
/// stripped); the value is `base64url(SHA-256(keyAuthorization))`. Emits JSON
/// or text unless `--silent`.
///
/// # Errors
///
/// Fails if `domain` is not a valid DNS name, the password or account key file
/// cannot be read or decrypted, or the key thumbprint or record name cannot be
/// computed.
// cancel-safe: prints DNS-01 setup instructions; pure compute + stdout.
pub(crate) async fn cmd_show_dns01(cli: &Cli, domain: &str, token: &ChallengeToken) -> Result<()> {
    let dns = DnsName::parse(domain).context("invalid --domain for show-dns-01")?;
    let pw = resolve_account_key_password(
        cli.account_key_password
            .as_ref()
            .map(secrecy::ExposeSecret::expose_secret),
        cli.account_key_password_file.as_deref(),
    )
    .await?;
    let key = load_account_key_with_password(
        &cli.account_key,
        pw.as_ref().map(secrecy::ExposeSecret::expose_secret),
    )
    .await?;
    let name = dns01::record_name(&dns)?;
    let value = dns01::txt_record_value(token, &key)?;
    super::emit_result(
        cli,
        || {
            serde_json::json!({
                "command": "show-dns-01",
                "domain": dns,
                "record_name": name,
                "record_type": "TXT",
                "record_value": value,
            })
        },
        || {
            crate::outln!();
            crate::outln!("=== DNS-01 Challenge ===");
            crate::outln!("Create a DNS TXT record:");
            crate::outln!("  Name:  {name}");
            crate::outln!("  Type:  TXT");
            crate::outln!("  Value: {value}");
            crate::outln!();
        },
    );
    Ok(())
}

/// Prints the DNS-PERSIST-01 TXT record for `domain` and the account URI.
///
/// `persist_until` is an optional Unix timestamp. If no account URL is
/// configured, looks up the existing account, or creates one when `agree_tos`
/// is set. Emits JSON or text unless `--silent`.
///
/// # Errors
///
/// Fails if the domain, issuer domain name, or policy is invalid; `build_client`
/// fails (invalid directory or account URL, unreadable password or key file, or
/// directory fetch/parse); account lookup or creation fails; or the record
/// name, account URI, or TXT value is rejected.
// cancel-safe: prints DNS-PERSIST-01 setup instructions; pure compute + stdout.
pub(crate) async fn cmd_show_dns_persist01(
    cli: &Cli,
    domain: &str,
    issuer_domain_name: &str,
    persist_policy: Option<&str>,
    persist_until: Option<u64>,
    agree_tos: bool,
) -> Result<()> {
    use crate::cli::OutputFormat;

    let dns = DnsName::parse(domain).context("invalid --domain for show-dns-persist-01")?;
    let _issuer_check = client::validate_issuer_domain_name(issuer_domain_name)
        .context("invalid --issuer-domain-name for show-dns-persist-01")?;
    if let Some(policy) = persist_policy {
        let _: &str = client::validate_caa_parameter_value(policy)
            .context("invalid --persist-policy for show-dns-persist-01")?;
    }
    let mut client = build_client(cli).await?;

    // Need account URL for the accounturi parameter
    if client.account_url().is_none() {
        if agree_tos {
            drop(client.create_account(None, true, None).await?);
        } else {
            drop(client.lookup_account().await?);
        }
    }
    let account_uri = client
        .account_url()
        .context("account URL not known")?
        .to_owned();

    let name = dns_persist01::record_name(&dns)?;
    let value = dns_persist01::txt_record_value(
        issuer_domain_name,
        &account_uri,
        persist_policy,
        persist_until,
    )?;

    if !cli.silent {
        if cli.output_format == OutputFormat::Json {
            outln!(
                "{}",
                serde_json::json!({
                    "command": "show-dns-persist-01",
                    "domain": dns,
                    "record_name": name,
                    "record_type": "TXT",
                    "record_value": value,
                    "issuer_domain_name": issuer_domain_name,
                    "account_uri": account_uri,
                    "persist_policy": persist_policy,
                    "persist_until": persist_until,
                })
            );
        } else {
            let issuer_names = vec![issuer_domain_name.to_owned()];
            dns_persist01::print_instructions(
                &dns,
                &issuer_names,
                &account_uri,
                persist_policy,
                persist_until,
            )?;
        }
    }
    Ok(())
}

/// Pre-authorizes one identifier via the CA's `newAuthz` endpoint and prints it.
///
/// `challenge_type` must be one of `http-01`, `dns-01`, `tls-alpn-01`, or
/// `dns-persist-01`; wildcards require a DNS-based type. `domain` may be a DNS
/// name or an IP literal. If no account URL is configured, looks up the
/// existing account, or creates one when `agree_tos` is set.
///
/// # Errors
///
/// Fails if `challenge_type` is unknown, a wildcard is paired with a non-DNS
/// challenge, `domain` is not a valid identifier, `build_client` fails, account
/// lookup/creation fails, `new_authorization` fails (no `newAuthz` in the
/// directory, HTTP/ACME error, or invalid response), or key authorization
/// cannot be computed.
// NOT cancel-safe: creates newAuthz on CA. Drop after POST cannot undo.
pub(crate) async fn cmd_pre_authorize(
    cli: &Cli,
    domain: &str,
    challenge_type: &str,
    agree_tos: bool,
) -> Result<()> {
    let wanted = ChallengeType::parse_strict(challenge_type)?;
    check_wildcard_compatible(&[domain], &wanted)?;
    let identifier = Identifier::from_str_auto(domain)?;

    let mut client = build_client(cli).await?;

    // Pre-authorization requires KID signing; look up account if URL not provided
    if client.account_url().is_none() {
        if agree_tos {
            drop(client.create_account(None, true, None).await?);
        } else {
            drop(client.lookup_account().await?);
        }
    }

    let (authz, authz_url) = client.new_authorization(identifier).await?;

    // Pre-compute key authorizations for any matching challenge tokens so the
    // text closure stays infallible.
    let key_auths: Vec<(String, String)> = authz
        .challenges
        .iter()
        .filter(|ch| ch.challenge_type == wanted)
        .filter_map(|ch| {
            ch.token
                .as_ref()
                .map(|token| (token.to_string(), token.clone()))
        })
        .map(|(text, token)| {
            challenge::key_authorization(&token, client.account_key()).map(|ka| (text, ka))
        })
        .collect::<Result<_>>()?;

    super::emit_result(
        cli,
        || {
            serde_json::json!({
                "command": "pre-authorize",
                "identifier": authz.identifier.value_str(),
                "identifier_type": authz.identifier.type_str(),
                "status": format!("{}", authz.status),
                "authz_url": authz_url,
                "challenges": authz.challenges.iter().map(|ch| serde_json::json!({
                    "type": ch.challenge_type,
                    "status": format!("{}", ch.status),
                    "url": ch.url,
                    "token": ch.token,
                })).collect::<Vec<_>>(),
            })
        },
        || {
            outln!("Authorization URL: {authz_url}");
            outln!(
                "Identifier:  {} ({})",
                authz.identifier.value_str(),
                authz.identifier.type_str()
            );
            outln!("Status:      {}", authz.status);
            for ch in &authz.challenges {
                if ch.challenge_type == wanted {
                    outln!("Challenge ({}):", ch.challenge_type);
                    outln!("  URL:   {}", ch.url);
                    outln!("  Status: {}", ch.status);
                    if let Some(token) = &ch.token {
                        outln!("  Token: {token}");
                        if let Some((_, key_auth)) =
                            key_auths.iter().find(|(tok, _)| tok == token.as_str())
                        {
                            outln!("  Key authorization: {key_auth}");
                        }
                    }
                }
            }
        },
    );
    Ok(())
}
