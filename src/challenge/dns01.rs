//! DNS-01 (RFC 8555 section 8.4).

use super::key_authorization;
use crate::jws::AccountKey;
use crate::outln;
use crate::types::ChallengeToken;
use crate::types::DnsName;
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use sha2::Digest as _;
use sha2::Sha256;

/// The value for the `_acme-challenge.<domain>` TXT record:
///   `base64url(SHA-256(keyAuthorization))`.
pub(crate) fn txt_record_value(
    token: &ChallengeToken,
    account_key: &AccountKey,
) -> anyhow::Result<String> {
    let auth = key_authorization(token, account_key)?;
    let digest = Sha256::digest(auth.as_bytes());
    Ok(URL_SAFE_NO_PAD.encode(digest))
}

/// Full DNS record name for the challenge.
///
/// For wildcard identifiers (`*.example.com`), the leading `*.` is
/// stripped per RFC 8555 §8.4 — the validation record is published
/// at the base zone, not under a literal `*` label.
pub(crate) fn record_name(domain: &DnsName) -> anyhow::Result<DnsName> {
    let base = domain
        .as_str()
        .strip_prefix("*.")
        .unwrap_or(domain.as_str());
    DnsName::parse_record_name(&format!("_acme-challenge.{base}"))
}

/// Print human-readable instructions for manual DNS record setup.
pub(crate) fn print_instructions(
    domain: &DnsName,
    token: &ChallengeToken,
    account_key: &AccountKey,
) -> anyhow::Result<()> {
    let name = record_name(domain)?;
    let value = txt_record_value(token, account_key)?;
    outln!();
    outln!("=== DNS-01 Challenge ===");
    outln!("Create a DNS TXT record:");
    outln!("  Name:  {name}");
    outln!("  Type:  TXT");
    outln!("  Value: {value}");
    outln!();
    Ok(())
}
