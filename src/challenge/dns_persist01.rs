//! DNS-PERSIST-01 (draft-ietf-acme-dns-persist).

use crate::client;
use crate::outln;
use crate::types::DnsName;

/// Maximum number of issuer domain names accepted by [`print_instructions`].
const MAX_ISSUER_DOMAIN_NAMES: usize = 10;

/// DNS record name for dns-persist-01 validation.
///
/// For wildcard identifiers (`*.example.com`), the leading `*.` is
/// stripped — the persistent validation record lives at the base zone.
///
/// # Errors
///
/// Fails if the resulting `_validation-persist.<base>` name exceeds 253
/// octets. Because `domain` is already a validated [`DnsName`], this is the
/// only reachable failure (a base longer than 233 octets); the other
/// [`DnsName::parse_record_name`] rules cannot trigger for an existing
/// `DnsName`.
pub(crate) fn record_name(domain: &DnsName) -> anyhow::Result<DnsName> {
    let base = domain
        .as_str()
        .strip_prefix("*.")
        .unwrap_or(domain.as_str());
    DnsName::parse_record_name(&format!("_validation-persist.{base}"))
}

/// Construct the TXT record value (RFC 8659 issue-value syntax).
///
///   `<issuer-domain-name>; accounturi=<uri>[; policy=<p>][; persistUntil=<ts>]`.
///
/// `persist_until`, when set, is a Unix timestamp in seconds, rendered as a
/// decimal number and appended as `persistUntil=<ts>`.
///
/// # Errors
///
/// Fails if `issuer_domain_name` is not a non-empty ASCII LDH domain name
/// (no `*`, `_`, or trailing dot; labels 1–63 octets; at most 253 octets
/// total), `account_uri` is not a non-empty ASCII URI without `;`, control
/// or space characters, userinfo, or fragment (or does not parse as a URL),
/// or `policy` is present but empty or contains bytes outside the RFC 8659
/// §4.2 value grammar. Formatting `persist_until` into the returned string
/// cannot fail.
pub(crate) fn txt_record_value(
    issuer_domain_name: &str,
    account_uri: &str,
    policy: Option<&str>,
    persist_until: Option<u64>,
) -> anyhow::Result<String> {
    use core::fmt::Write as _;

    let issuer = client::validate_issuer_domain_name(issuer_domain_name)?;
    let uri = client::validate_account_uri(account_uri)?;
    let mut value = format!("{issuer}; accounturi={uri}");
    if let Some(raw) = policy {
        let valid = client::validate_caa_parameter_value(raw)?;
        write!(&mut value, "; policy={valid}")?;
    }
    if let Some(ts) = persist_until {
        write!(&mut value, "; persistUntil={ts}")?;
    }
    Ok(value)
}

/// Print operator instructions for creating the DNS-PERSIST-01 TXT record.
///
/// Validates that `issuer_domain_names` has 1 to [`MAX_ISSUER_DOMAIN_NAMES`]
/// entries and that every entry is a valid issuer domain name; the first is
/// used in the record value and all are listed when there is more than one.
///
/// # Errors
///
/// Fails if [`record_name`] fails, `issuer_domain_names` has fewer than 1 or
/// more than [`MAX_ISSUER_DOMAIN_NAMES`] entries, any entry is not a valid
/// issuer domain name, or [`txt_record_value`] rejects `account_uri` or
/// `policy`.
pub(crate) fn print_instructions(
    domain: &DnsName,
    issuer_domain_names: &[String],
    account_uri: &str,
    policy: Option<&str>,
    persist_until: Option<u64>,
) -> anyhow::Result<()> {
    let name = record_name(domain)?;
    // L7 (security): issuer names come from the ACME directory; bound the list
    // and validate every entry before rendering it verbatim to the operator.
    if !(1..=MAX_ISSUER_DOMAIN_NAMES).contains(&issuer_domain_names.len()) {
        anyhow::bail!(
            "issuer_domain_names must contain between 1 and {MAX_ISSUER_DOMAIN_NAMES} entries (got {})",
            issuer_domain_names.len()
        );
    }
    for idn in issuer_domain_names {
        drop(client::validate_issuer_domain_name(idn)?);
    }
    let issuer = issuer_domain_names
        .first()
        .ok_or_else(|| anyhow::anyhow!("issuer_domain_names is empty"))?;
    let value = txt_record_value(issuer, account_uri, policy, persist_until)?;
    outln!();
    outln!("=== DNS-PERSIST-01 Challenge ===");
    outln!("Create a DNS TXT record:");
    outln!("  Name:  {name}");
    outln!("  Type:  TXT");
    outln!("  Value: {value}");
    if issuer_domain_names.len() > 1 {
        outln!();
        outln!("Available issuer domain names (you may use any one):");
        for idn in issuer_domain_names {
            outln!("  - {idn}");
        }
    }
    outln!();
    outln!("This record is persistent - it can be reused for future issuances.");
    outln!("Unlike dns-01, it does not need to change per issuance.");
    outln!();
    Ok(())
}
