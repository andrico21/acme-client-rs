//! DNS-PERSIST-01 (draft-ietf-acme-dns-persist).

use crate::client;
use crate::outln;
use crate::types::DnsName;

const MAX_ISSUER_DOMAIN_NAMES: usize = 10;

/// DNS record name for dns-persist-01 validation.
///
/// For wildcard identifiers (`*.example.com`), the leading `*.` is
/// stripped — the persistent validation record lives at the base zone.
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
