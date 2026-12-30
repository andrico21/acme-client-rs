//! TLS-ALPN-01 (RFC 8737).

use super::key_authorization;
use crate::jws::AccountKey;
use crate::outln;
use crate::types::ChallengeToken;
use sha2::Digest as _;
use sha2::Sha256;

/// ALPN protocol identifier.
pub(crate) const ACME_TLS_ALPN_PROTOCOL: &[u8] = b"acme-tls/1";

/// OID for the `acmeIdentifier` certificate extension (1.3.6.1.5.5.7.1.31).
pub(crate) const ACME_IDENTIFIER_OID: &[u64] = &[1, 3, 6, 1, 5, 5, 7, 1, 31];

/// Compute the DER-encoded `acmeIdentifier` extension value.
///
/// This is the SHA-256 hash of the key authorization wrapped in an ASN.1
/// OCTET STRING (tag 0x04, length 0x20, 32 bytes of hash).
///
/// # Errors
///
/// Fails if the account key's JWK thumbprint cannot be computed while building
/// the key authorization: for an EC key, when its verifying key's SEC1 point
/// has no x or y coordinate.
pub(crate) fn acme_identifier_value(
    token: &ChallengeToken,
    account_key: &AccountKey,
) -> anyhow::Result<Vec<u8>> {
    let auth = key_authorization(token, account_key)?;
    let hash = Sha256::digest(auth.as_bytes());
    let mut der = Vec::with_capacity(34);
    der.push(0x04); // OCTET STRING tag
    der.push(0x20); // length = 32
    der.extend_from_slice(&hash);
    Ok(der)
}

/// Print human-readable instructions for manual TLS-ALPN-01 setup.
///
/// # Errors
///
/// Fails if the `acmeIdentifier` extension value cannot be computed because the
/// account key's JWK thumbprint cannot be computed (see [`acme_identifier_value`]).
pub(crate) fn print_instructions(
    domain: &str,
    token: &ChallengeToken,
    account_key: &AccountKey,
) -> anyhow::Result<()> {
    use core::fmt::Write as _;

    let value = acme_identifier_value(token, account_key)?;
    let mut hex = String::with_capacity(value.len().saturating_mul(2));
    for byte in &value {
        // Writing to a `String` cannot fail.
        write!(hex, "{byte:02x}").unwrap_or_default();
    }
    let alpn = String::from_utf8_lossy(ACME_TLS_ALPN_PROTOCOL);
    let oid = ACME_IDENTIFIER_OID
        .iter()
        .map(u64::to_string)
        .collect::<Vec<_>>()
        .join(".");
    outln!();
    outln!("=== TLS-ALPN-01 Challenge ===");
    outln!("Domain: {domain}");
    outln!("ALPN protocol: {alpn}");
    outln!("acmeIdentifier extension OID: {oid}");
    outln!("acmeIdentifier extension (hex): {hex}");
    outln!();
    outln!("Configure a TLS server on port 443 with a self-signed");
    outln!("certificate containing this extension.");
    Ok(())
}
