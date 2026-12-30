//! Certificate-management subcommands (revoke, renewal-info).

use crate::sanitize;
use std::path::Path;
use time::format_description::well_known::Rfc3339;
use tokio::fs;

use anyhow::{Context as _, Result};

use crate::cli::Cli;
use crate::client::compute_cert_id;
use crate::csr::pem_to_der;
use crate::{build_client, outln};

/// Revokes the certificate at `cert_path` with the ACME server and reports the
/// result unless `--silent` is set.
///
/// `reason` is an optional RFC 5280 §5.3.1 revocation reason code sent as-is;
/// `None` omits it. Without `--account-url`, the account is looked up for the
/// key, or created (accepting the CA's terms) when `agree_tos` is true.
///
/// # Errors
///
/// Fails if `build_client` fails (directory URL, account key/password, HTTP
/// client setup, directory fetch/parse or advertised URLs, or invalid
/// `--account-url`), if the server lacks `revokeCert`, if `lookup_account` fails (no account for the key,
/// transport, CA rejection, invalid location, or invalid response JSON), if
/// `create_account` fails (EAB required, transport, CA rejection, invalid
/// location, or invalid response JSON), if the certificate file cannot be read
/// or is not valid PEM, or if `revoke_certificate` fails (transport or CA
/// rejection).
// NOT cancel-safe: revokes certificate on CA — irreversible side effect.
pub(crate) async fn cmd_revoke(
    cli: &Cli,
    cert_path: &Path,
    reason: Option<u8>,
    agree_tos: bool,
) -> Result<()> {
    let mut client = build_client(cli).await?;
    // First, because the next step may register an account.
    let _: &url::Url = client.revoke_url()?;

    // Revocation with an account key requires KID signing (RFC 8555 §7.6).
    // If no --account-url was provided, look up the existing account first.
    if client.account_url().is_none() {
        if agree_tos {
            drop(client.create_account(None, true, None).await?);
        } else {
            drop(client.lookup_account().await?);
        }
    }

    let pem_data = fs::read_to_string(cert_path)
        .await
        .with_context(|| format!("failed to read certificate from {}", cert_path.display()))?;
    let cert_der = pem_to_der(&pem_data)?;
    client.revoke_certificate(&cert_der, reason).await?;
    super::emit_result(
        cli,
        || {
            serde_json::json!({
                "command": "revoke-cert",
                "path": cert_path.display().to_string(),
                "reason": reason,
            })
        },
        || outln!("Certificate revoked"),
    );
    Ok(())
}

/// Queries ACME Renewal Information (ARI, RFC 9773) for the certificate at
/// `cert_path` and prints the renewal window and optional `Retry-After` in
/// seconds unless `--silent` is set.
///
/// It also prints the `CertID` and optional explanation URL; in text mode it
/// reports whether the current UTC time is before, inside, or after the
/// suggested window.
///
/// The `CertID` is the unpadded base64url encoding of the AKI `keyIdentifier`,
/// a `.`, and the unpadded base64url encoding of the DER-encoded serial number
/// without its tag and length bytes (RFC 9773 §4.1).
///
/// # Errors
///
/// Fails if `build_client` fails (directory URL, account key/password, HTTP
/// client setup, directory fetch/parse or advertised URLs, or invalid
/// `--account-url`), if the certificate file cannot be read or is not valid
/// PEM, if `compute_cert_id` fails (invalid X.509, missing or malformed
/// Authority Key Identifier extension, or missing `keyIdentifier`), or if
/// `get_renewal_info` fails (server lacks `renewalInfo`, invalid ARI URL,
/// transport, CA rejection, invalid response JSON, or an invalid suggested
/// window: non-RFC 3339 timestamp or `end` not after `start`).
// cancel-safe: queries ARI endpoint; pure read.
pub(crate) async fn cmd_renewal_info(cli: &Cli, cert_path: &Path) -> Result<()> {
    let client = build_client(cli).await?;

    let pem_data = fs::read_to_string(cert_path)
        .await
        .with_context(|| format!("failed to read certificate from {}", cert_path.display()))?;
    let cert_der = pem_to_der(&pem_data)?;
    let cert_id = compute_cert_id(&cert_der)?;
    let (info, retry_after) = client.get_renewal_info(&cert_der).await?;

    super::emit_result(
        cli,
        || {
            serde_json::json!({
                "command": "renewal-info",
                "cert_id": cert_id,
                "suggested_window": {
                    "start": info.suggested_window.start,
                    "end": info.suggested_window.end,
                },
                "explanation_url": info.explanation_url,
                "retry_after": retry_after,
            })
        },
        || {
            outln!("CertID:   {cert_id}");
            outln!("Suggested renewal window:");
            outln!("  Start:  {}", info.suggested_window.start);
            outln!("  End:    {}", info.suggested_window.end);
            if let Some(url) = &info.explanation_url {
                outln!("  Explanation: {}", sanitize::untrusted_inline(url));
            }

            // Show whether renewal is due
            if let Ok(end) = time::OffsetDateTime::parse(&info.suggested_window.end, &Rfc3339) {
                let now = time::OffsetDateTime::now_utc();
                if now >= end {
                    outln!("Status:   renewal overdue (window has passed)");
                } else if let Ok(start) =
                    time::OffsetDateTime::parse(&info.suggested_window.start, &Rfc3339)
                {
                    if now >= start {
                        outln!("Status:   renewal recommended (within window)");
                    } else {
                        let until = start.unix_timestamp().saturating_sub(now.unix_timestamp());
                        outln!(
                            "Status:   not yet due ({} days until window opens)",
                            time::Duration::seconds(until).whole_days()
                        );
                    }
                } else {
                    // The window start is not a valid date.
                }
            }
            if let Some(secs) = retry_after {
                outln!("Retry-After: {secs}s");
            }
        },
    );
    Ok(())
}
