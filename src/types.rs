//! ACME protocol types per RFC 8555.

use alloc::borrow::Cow;
use core::fmt;
use core::fmt::Display;
use core::fmt::Formatter;
use core::net::IpAddr;
use core::result;
use std::collections::HashMap;
use time::format_description::well_known::Rfc3339;

use anyhow::{Context as _, Result, bail};
use serde::{Deserialize, Serialize};

use crate::sanitize::untrusted_inline;

// ── Challenge type (RFC 8555 §8) ────────────────────────────────────────────

/// ACME challenge type — strongly-typed replacement for the prior
/// string-literal comparisons.
///
/// `Unknown(String)` preserves forward-compat: if the CA advertises a challenge
/// type we don't recognize (RFC 8737 tls-alpn-01 extensions, future RFC
/// variants), we deserialize it intact and let the standard "match my preferred
/// type" filter skip it, rather than failing the whole order parse.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum ChallengeType {
    /// ACME `http-01` challenge (RFC 8555 §8.3).
    Http01,
    /// ACME `dns-01` challenge (RFC 8555 §8.4).
    Dns01,
    /// ACME `tls-alpn-01` challenge (RFC 8737).
    TlsAlpn01,
    /// `dns-persist-01` challenge (draft-ietf-acme-dns-persist).
    DnsPersist01,
    /// Unrecognized wire challenge type, kept verbatim for forward compatibility.
    Unknown(String),
}

impl ChallengeType {
    /// Wire-format challenge type string, e.g. `http-01`; `Unknown` returns its stored text.
    pub(crate) const fn as_str(&self) -> &str {
        match self {
            Self::Http01 => "http-01",
            Self::Dns01 => "dns-01",
            Self::TlsAlpn01 => "tls-alpn-01",
            Self::DnsPersist01 => "dns-persist-01",
            Self::Unknown(text) => text.as_str(),
        }
    }

    /// Parse a challenge type string, accepting only the four known types.
    ///
    /// # Errors
    ///
    /// Fails if `text` is not one of `http-01`, `dns-01`, `tls-alpn-01`, or
    /// `dns-persist-01`.
    pub(crate) fn parse_strict(text: &str) -> Result<Self> {
        match text {
            "http-01" => Ok(Self::Http01),
            "dns-01" => Ok(Self::Dns01),
            "tls-alpn-01" => Ok(Self::TlsAlpn01),
            "dns-persist-01" => Ok(Self::DnsPersist01),
            other => bail!(
                "unknown challenge type {other:?}; expected one of: \
                 http-01, dns-01, tls-alpn-01, dns-persist-01"
            ),
        }
    }
}

impl From<String> for ChallengeType {
    fn from(text: String) -> Self {
        match text.as_str() {
            "http-01" => Self::Http01,
            "dns-01" => Self::Dns01,
            "tls-alpn-01" => Self::TlsAlpn01,
            "dns-persist-01" => Self::DnsPersist01,
            _ => Self::Unknown(text),
        }
    }
}

impl Display for ChallengeType {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        match self {
            // Security: `as_str` stays lossless (equality + ACME_CHALLENGE_TYPE
            // hook value); only the human-facing rendering is scrubbed.
            Self::Unknown(text) => f.write_str(&untrusted_inline(text)),
            Self::Http01 | Self::Dns01 | Self::TlsAlpn01 | Self::DnsPersist01 => {
                f.write_str(self.as_str())
            }
        }
    }
}

impl Serialize for ChallengeType {
    fn serialize<S>(&self, serializer: S) -> result::Result<S::Ok, S::Error>
    where
        S: serde::Serializer,
    {
        serializer.serialize_str(self.as_str())
    }
}

impl<'de> Deserialize<'de> for ChallengeType {
    fn deserialize<D>(deserializer: D) -> result::Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        Ok(Self::from(String::deserialize(deserializer)?))
    }
}

// ── Directory (RFC 8555 §7.1.1) ─────────────────────────────────────────────

/// ACME Directory resource - the entry-point for all ACME operations.
#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct Directory {
    /// URL that issues fresh replay nonces (`newNonce`).
    pub new_nonce: url::Url,
    /// URL for account registration and lookup (`newAccount`).
    pub new_account: url::Url,
    /// URL for submitting new orders (`newOrder`).
    pub new_order: url::Url,
    /// Pre-authorization endpoint (`newAuthz`); `None` when the CA does not support pre-authorization.
    pub new_authz: Option<url::Url>,
    /// Absent when the CA offers no revocation.
    pub revoke_cert: Option<url::Url>,
    /// URL for account key rollover (`keyChange`).
    pub key_change: url::Url,
    /// ACME Renewal Information endpoint (`renewalInfo`); `None` when the CA does not support ARI.
    pub renewal_info: Option<url::Url>,
    /// Optional CA metadata; `None` when the directory omits `meta`.
    pub meta: Option<DirectoryMeta>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
#[expect(
    dead_code,
    reason = "RFC 8555 wire shape; unread fields kept for forward-compat"
)]
/// CA metadata advertised in the directory's `meta` object; every field is optional.
pub(crate) struct DirectoryMeta {
    /// URL of the CA's terms of service, if advertised.
    pub terms_of_service: Option<String>,
    /// URL of the CA's website, if advertised.
    pub website: Option<String>,
    /// CAA issuer domain names the CA recognizes as itself when validating CAA
    /// `issue`/`issuewild` records, if advertised.
    pub caa_identities: Option<Vec<String>>,
    /// Whether the CA requires External Account Binding; `None` when the field is absent.
    pub external_account_required: Option<bool>,
    /// Certificate profiles (draft-ietf-acme-profiles-01 §3).
    /// Maps profile name → human-readable description.
    pub profiles: Option<HashMap<String, String>>,
}

// ── Identifier (RFC 8555 §9.7.7, RFC 8738 for IP) ────────────────────────────

/// Validated DNS name suitable for use as an ACME identifier.
///
/// The inner string is **always** the output of [`validate_and_normalize_dns`]
/// (lowercased ASCII, A-label IDN, RFC-conformant labels, optional leftmost
/// `*` wildcard). The field is private — construction is only possible via
/// [`DnsName::parse`] or deserialization (which routes through the same
/// validator via `try_from = "String"`). This makes the
/// "DNS name was checked" invariant a static property of the type.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub(crate) struct DnsName(String);

impl DnsName {
    /// Validate and normalize `input` from a user-controlled source (CLI
    /// `--domain`, config file), returning a `DnsName` whose inner string
    /// is the canonical form. Lowercases, IDN A-label conversion, etc.
    ///
    /// # Errors
    ///
    /// Fails if [`validate_and_normalize_dns`] rejects `input` (empty input,
    /// misplaced `*`, IDN conversion failure, disallowed characters, or
    /// label/length limits).
    pub(crate) fn parse(input: &str) -> Result<Self> {
        Ok(Self(validate_and_normalize_dns(input)?))
    }

    /// Validate `input` from an untrusted-but-authoritative source (CA
    /// server response). Unlike [`DnsName::parse`], this REJECTS any input
    /// that is not already in canonical form -- RFC 8555 §7.1.4 requires
    /// the CA to echo identifiers verbatim, so a server returning
    /// `Example.COM` is non-conformant (and is the canonical SEC-04
    /// argv-injection vector if accepted and silently normalized).
    ///
    /// # Errors
    ///
    /// Fails if [`validate_and_normalize_dns`] rejects `input`, or if the
    /// normalized form differs from `input` (e.g. uppercase or a trailing dot).
    pub(crate) fn parse_canonical(input: &str) -> Result<Self> {
        let normalized = validate_and_normalize_dns(input)?;
        if normalized != input {
            bail!("DNS identifier {input:?} is not in canonical form (expected {normalized:?})");
        }
        Ok(Self(normalized))
    }

    /// Borrow the canonical DNS string.
    pub(crate) fn as_str(&self) -> &str {
        &self.0
    }

    /// Validate an ACME challenge **record name** (e.g.
    /// `_acme-challenge.example.com`). Unlike [`DnsName::parse`], which is
    /// LDH-only for certificate identifiers, this permits the leading `_`
    /// service label. NOT for certificate identifiers.
    ///
    /// # Errors
    ///
    /// Fails if [`validate_and_normalize_record_name`] rejects `input` (same
    /// rules as DNS identifiers, with `_` allowed in any label).
    pub(crate) fn parse_record_name(input: &str) -> Result<Self> {
        Ok(Self(validate_and_normalize_record_name(input)?))
    }
}

impl Display for DnsName {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl AsRef<str> for DnsName {
    fn as_ref(&self) -> &str {
        &self.0
    }
}

impl From<DnsName> for String {
    #[inline]
    fn from(n: DnsName) -> Self {
        n.0
    }
}

impl TryFrom<String> for DnsName {
    type Error = anyhow::Error;
    fn try_from(text: String) -> Result<Self> {
        Self::parse_canonical(&text)
    }
}

/// ACME identifier (RFC 8555 §9.7.7, RFC 8738 §3 for IP).
///
/// Modeled as an enum so DNS-only vs IP-only branches are type-checked
/// rather than discovered via a string comparison on a `type` field.
/// `Dns` carries a validated [`DnsName`]; `Ip` carries a parsed
/// [`std::net::IpAddr`] whose `Display` form is RFC 5952-canonical.
///
/// Wire format (unchanged): `{"type":"dns"|"ip","value":"..."}`.
/// Deserialization routes the `value` through each variant's validating
/// constructor — a server returning a malformed IP, mixed-case DNS, or
/// shell-metacharacter-injected name is rejected at the parse boundary.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", content = "value", rename_all = "lowercase")]
pub(crate) enum Identifier {
    /// DNS identifier; the value is a validated canonical [`DnsName`].
    Dns(DnsName),
    /// IP address identifier; the value is a parsed [`IpAddr`].
    Ip(IpAddr),
}

impl Identifier {
    /// Construct a DNS identifier from raw input, validating + normalizing.
    ///
    /// # Errors
    ///
    /// Fails if [`DnsName::parse`] rejects `value`.
    pub(crate) fn dns(value: &str) -> Result<Self> {
        Ok(Self::Dns(DnsName::parse(value)?))
    }

    /// Construct an IP identifier per RFC 8738. IPv6 is normalized to
    /// RFC 5952 form by the `IpAddr` round-trip.
    ///
    /// # Errors
    ///
    /// Fails if `value` does not parse as an IPv4 or IPv6 address.
    pub(crate) fn ip(value: &str) -> Result<Self> {
        let addr: IpAddr = value
            .parse()
            .with_context(|| format!("not a valid IP address: {value}"))?;
        Ok(Self::Ip(addr))
    }

    /// Auto-detect whether `value` is an IP literal or a DNS name and
    /// dispatch to the appropriate validating constructor.
    ///
    /// - Bare IPv4 (`1.2.3.4`) → [`Identifier::Ip`]
    /// - Bare IPv6 (`::1`, `2001:db8::1`) → [`Identifier::Ip`]
    /// - Bracketed IPv6 (`[::1]`) → [`Identifier::Ip`] (brackets stripped)
    /// - Unbalanced brackets (`[::1`, `::1]`) → error, never silently
    ///   reinterpreted as a DNS name
    /// - Anything else → [`Identifier::Dns`] via [`DnsName::parse`]
    ///
    /// # Errors
    ///
    /// Fails if `value` has unbalanced brackets, a bracketed payload that is
    /// not an IP address, or a DNS fallback rejected by [`DnsName::parse`].
    pub(crate) fn from_str_auto(value: &str) -> Result<Self> {
        match value.strip_circumfix("[", "]") {
            // Balanced brackets are the IPv6-literal form and nothing else:
            // a non-IP payload is an error, not a DNS name.
            Some(inner) => Self::ip(inner),
            None if !value.starts_with('[') && !value.ends_with(']') => {
                if value.parse::<IpAddr>().is_ok() {
                    Self::ip(value)
                } else {
                    Self::dns(value)
                }
            }
            None => bail!("unbalanced IPv6 brackets in identifier: {value}"),
        }
    }

    /// `true` if this identifier is an IP literal.
    #[cfg(test)]
    pub(crate) const fn is_ip(&self) -> bool {
        matches!(self, Self::Ip(_))
    }

    /// Wire-format `type` tag (`"dns"` or `"ip"`), for JSON output, logs,
    /// and human-readable formatting.
    pub(crate) const fn type_str(&self) -> &'static str {
        match self {
            Self::Dns(_) => "dns",
            Self::Ip(_) => "ip",
        }
    }

    /// Canonical wire-format `value` string. Allocates only for IP.
    /// Use [`Identifier::as_dns`] + [`DnsName::as_str`] for zero-alloc
    /// DNS-only access.
    pub(crate) fn value_str(&self) -> Cow<'_, str> {
        match self {
            Self::Dns(n) => Cow::Borrowed(n.as_str()),
            Self::Ip(address) => Cow::Owned(address.to_string()),
        }
    }

    /// Borrow the inner [`DnsName`] when this identifier is a DNS name,
    /// returning `None` for IP identifiers. Used by DNS-only call paths
    /// that take `&DnsName` directly instead of going through
    /// [`Identifier::value_str`].
    pub(crate) const fn as_dns(&self) -> Option<&DnsName> {
        match self {
            Self::Dns(n) => Some(n),
            Self::Ip(_) => None,
        }
    }
}

impl Display for Identifier {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        match self {
            Self::Dns(n) => f.write_str(n.as_str()),
            Self::Ip(address) => write!(f, "{address}"),
        }
    }
}

/// Whether `_` is permitted in a normalized DNS name.
///
/// Certificate `dNSName` identifiers follow RFC 5280 §7 / RFC 1034
/// preferred name syntax (LDH only — letters, digits, hyphen); `_` is
/// NOT a legal hostname character and MUST be rejected. Challenge record
/// names (`_acme-challenge`, `_validation-persist`) are not certificate
/// identifiers and legitimately carry an underscore service label, so
/// they use a distinct entry point that permits it.
#[derive(Clone, Copy, PartialEq, Eq)]
enum UnderscorePolicy {
    /// Reject `_` in every label (certificate identifiers).
    Reject,
    /// Allow `_` anywhere in the normalized name (challenge record names).
    AllowServiceLabel,
}

/// Validate and normalize a certificate DNS identifier (LDH-only) per
/// RFC 8555 §7.1.3 / §9.7.5 and RFC 5280 §7 (RFC 1034 preferred name
/// syntax).
///
/// Rejects `_`; use [`validate_and_normalize_record_name`] for
/// ACME challenge record names that need a leading `_` service label.
///
/// # Errors
///
/// Fails if `input` is empty, has a misplaced `*`, fails IDN conversion,
/// contains disallowed characters, or has an empty label, a label that
/// starts or ends with `-` or exceeds 63 octets, or has a normalized base
/// name over 253 octets (any `*.` prefix is not counted).
pub(crate) fn validate_and_normalize_dns(input: &str) -> Result<String> {
    validate_and_normalize_dns_with(input, UnderscorePolicy::Reject)
}

/// Validate and normalize an ACME challenge **record name**, permitting
/// the leading `_` service label (`_acme-challenge.<host>`,
/// `_validation-persist.<host>`).
///
/// Same label/length/IDN rules as
/// [`validate_and_normalize_dns`]; only the underscore is additionally
/// allowed. NOT for certificate identifiers.
///
/// # Errors
///
/// Fails for the same reasons as [`validate_and_normalize_dns`], except
/// that `_` is allowed.
pub(crate) fn validate_and_normalize_record_name(input: &str) -> Result<String> {
    validate_and_normalize_dns_with(input, UnderscorePolicy::AllowServiceLabel)
}

/// Steps:
/// 1. Strip a single trailing dot — RFC 1034 preferred name syntax used
///    in certificates has no trailing dot (the dot is the zone-file
///    convention for an absolute name).
/// 2. Reject empty / whitespace-only input.
/// 3. Validate wildcard form: `*` is allowed only as the leftmost label,
///    exactly once, and must be followed by a base domain. Multiple `*`
///    or `*` not in the leftmost position is malformed (RFC 8555 §7.1.3).
/// 4. Run the base (non-wildcard) part through `idna::domain_to_ascii`
///    which lowercases ASCII, validates the labels, and converts any
///    U-labels to A-labels (`xn--…`) per RFC 5890. The wildcard prefix
///    is re-attached after IDN conversion (idna does not accept `*`).
///
/// # Errors
///
/// Fails if `input` is empty, has a misplaced `*`, fails IDN conversion,
/// contains characters outside the allowed set, or has an empty label, a
/// label that starts or ends with `-` or exceeds 63 octets, or a normalized
/// base name over 253 octets (any `*.` prefix is not counted).
fn validate_and_normalize_dns_with(input: &str, underscore: UnderscorePolicy) -> Result<String> {
    let trimmed = input.trim_end_matches('.');
    if trimmed.is_empty() {
        bail!("empty DNS identifier");
    }

    let (had_wildcard, base) = if let Some(rest) = trimmed.strip_prefix("*.") {
        if rest.contains('*') {
            bail!("wildcard '*' must appear only as the leftmost label (got {input:?})");
        }
        if rest.is_empty() {
            bail!("wildcard requires a base domain (got {input:?})");
        }
        (true, rest)
    } else {
        if trimmed.contains('*') {
            bail!("'*' is only allowed as the leftmost label (got {input:?})");
        }
        (false, trimmed)
    };

    let normalized_base = idna::domain_to_ascii(base)
        .map_err(|error| anyhow::anyhow!("invalid DNS identifier {input:?}: {error}"))?;

    if !normalized_base.chars().all(|symbol| {
        symbol.is_ascii_alphanumeric()
            || symbol == '.'
            || symbol == '-'
            || (symbol == '_' && underscore == UnderscorePolicy::AllowServiceLabel)
    }) {
        bail!(
            "DNS identifier {input:?} contains characters outside [A-Za-z0-9.-] after normalization"
        );
    }
    for label in normalized_base.split('.') {
        if label.is_empty() {
            bail!("DNS identifier {input:?} contains an empty label");
        }
        if label.starts_with('-') || label.ends_with('-') {
            bail!("DNS identifier {input:?} has a label that starts or ends with '-'");
        }
        if label.len() > 63 {
            bail!("DNS identifier {input:?} has a label longer than 63 octets");
        }
    }
    if normalized_base.len() > 253 {
        bail!("DNS identifier {input:?} exceeds 253 octets");
    }

    Ok(if had_wildcard {
        format!("*.{normalized_base}")
    } else {
        normalized_base
    })
}

/// Validate an identifier we received from the ACME server.
///
/// With the enum-based [`Identifier`], all SEC-04 defense is enforced at
/// the serde boundary: IP-parse failures, unknown `type` values, and
/// non-canonical DNS strings (RFC 8555 §7.1.4 echo-back violations) are
/// all caught during deserialization by [`DnsName::parse_canonical`] and
/// `IpAddr`'s own `FromStr`. This function remains as a no-op marker
/// for callers that want to assert "yes, I validated this", and as the
/// extension point for any future post-parse identifier checks.
///
/// # Errors
///
/// Never fails: it always returns `Ok(())`; validation happens during
/// deserialization.
#[expect(
    clippy::unnecessary_wraps,
    reason = "extension point: callers already handle a refusal"
)]
pub(crate) const fn validate_server_identifier(_id: &Identifier) -> Result<()> {
    Ok(())
}

// ── Account (RFC 8555 §7.1.2, §7.3) ─────────────────────────────────────────

/// Request body for `newAccount` (RFC 8555 §7.3); unset fields are omitted from JSON.
#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct NewAccountRequest {
    /// Whether the client agrees to the CA's terms of service; `None` omits the field.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub terms_of_service_agreed: Option<bool>,
    /// Contact URLs for the account (e.g. `mailto:`); `None` omits the field.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub contact: Option<Vec<String>>,
    /// External Account Binding JWS object; `None` omits the field.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub external_account_binding: Option<serde_json::Value>,
    /// RFC 8555 §7.3.1: forbids the server from creating an account, turning
    /// `newAccount` into a pure lookup that returns `accountDoesNotExist`
    /// instead of registering. Omitted entirely for real registrations.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub only_return_existing: Option<bool>,
}

/// Account object returned by the CA (RFC 8555 §7.1.2).
#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
#[expect(
    dead_code,
    reason = "RFC 8555 wire shape; unread fields kept for forward-compat"
)]
pub(crate) struct Account {
    /// Account status (`valid`, `deactivated`, or `revoked`).
    pub status: AccountStatus,
    /// Contact URLs registered on the account, if any.
    pub contact: Option<Vec<String>>,
    /// Whether the account agreed to the CA's terms of service, if reported.
    pub terms_of_service_agreed: Option<bool>,
    /// URL listing the account's orders, if the CA advertises one.
    pub orders: Option<url::Url>,
}

/// Lifecycle status of an ACME account.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub(crate) enum AccountStatus {
    /// Account is in good standing.
    Valid,
    /// Account was deactivated by the client.
    Deactivated,
    /// Account was revoked by the CA.
    Revoked,
}

impl Display for AccountStatus {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        match self {
            Self::Valid => write!(f, "valid"),
            Self::Deactivated => write!(f, "deactivated"),
            Self::Revoked => write!(f, "revoked"),
        }
    }
}

/// Request body that deactivates an account (RFC 8555 §7.3.6).
#[derive(Debug, Serialize)]
pub(crate) struct DeactivateAccountRequest {
    /// Desired account status; the deactivation flow sends `"deactivated"`.
    pub status: String,
}

// ── Order (RFC 8555 §7.1.3, §7.4) ───────────────────────────────────────────

/// Request body for `newOrder` (RFC 8555 §7.4); unset optional fields are omitted.
#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct NewOrderRequest {
    /// Identifiers the certificate should cover.
    pub identifiers: Vec<Identifier>,
    /// Requested notBefore date in RFC 3339 format; `None` omits the field.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub not_before: Option<String>,
    /// Requested notAfter date in RFC 3339 format; `None` omits the field.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub not_after: Option<String>,
    /// ARI replacement indicator (RFC 9773 §5) - the certID of the cert being replaced.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub replaces: Option<String>,
    /// Certificate profile (draft-ietf-acme-profiles-01 §4).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub profile: Option<String>,
}

/// Order object returned by the CA (RFC 8555 §7.1.3).
#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
#[expect(
    dead_code,
    reason = "RFC 8555 wire shape; unread fields kept for forward-compat"
)]
pub(crate) struct Order {
    /// Order status (`pending`, `ready`, `processing`, `valid`, or `invalid`).
    pub status: OrderStatus,
    /// Order expiry timestamp in RFC 3339 format, if the CA sets one.
    pub expires: Option<String>,
    /// Identifiers included in the order.
    pub identifiers: Vec<Identifier>,
    /// Requested notBefore date in RFC 3339 format, if the CA echoes one.
    pub not_before: Option<String>,
    /// Requested notAfter date in RFC 3339 format, if the CA echoes one.
    pub not_after: Option<String>,
    /// URLs of the authorizations that must be satisfied.
    pub authorizations: Vec<url::Url>,
    /// URL to submit the CSR for finalization.
    pub finalize: url::Url,
    /// URL of the issued certificate; `None` until the order is valid.
    pub certificate: Option<url::Url>,
    /// Certificate profile (draft-ietf-acme-profiles-01 §4).
    pub profile: Option<String>,
}

/// Lifecycle status of an ACME order.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub(crate) enum OrderStatus {
    /// Order awaits authorizations and finalization.
    Pending,
    /// All authorizations are valid and the order is ready to finalize.
    Ready,
    /// The CA is issuing the certificate.
    Processing,
    /// The certificate has been issued.
    Valid,
    /// The order failed or expired.
    Invalid,
}

impl Display for OrderStatus {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        match self {
            Self::Pending => write!(f, "pending"),
            Self::Ready => write!(f, "ready"),
            Self::Processing => write!(f, "processing"),
            Self::Valid => write!(f, "valid"),
            Self::Invalid => write!(f, "invalid"),
        }
    }
}

// ── Authorization (RFC 8555 §7.1.4) ─────────────────────────────────────────

/// Authorization object for one identifier (RFC 8555 §7.1.4).
#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
#[expect(
    dead_code,
    reason = "RFC 8555 wire shape; unread fields kept for forward-compat"
)]
pub(crate) struct Authorization {
    /// Identifier being authorized.
    pub identifier: Identifier,
    /// Authorization status (`pending`, `valid`, `invalid`, `deactivated`, `expired`, or `revoked`).
    pub status: AuthorizationStatus,
    /// Authorization expiry timestamp in RFC 3339 format, if the CA sets one.
    pub expires: Option<String>,
    /// Challenges the client may complete to authorize the identifier.
    pub challenges: Vec<Challenge>,
    /// `Some(true)` when the authorization is for a wildcard name; `None` when
    /// the field is absent.
    pub wildcard: Option<bool>,
}

/// Lifecycle status of an ACME authorization.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub(crate) enum AuthorizationStatus {
    /// Authorization has not been completed.
    Pending,
    /// Identifier is authorized.
    Valid,
    /// Authorization attempt failed.
    Invalid,
    /// Authorization was deactivated by the client.
    Deactivated,
    /// Authorization has expired.
    Expired,
    /// Authorization was revoked by the CA.
    Revoked,
}

impl Display for AuthorizationStatus {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        match self {
            Self::Pending => write!(f, "pending"),
            Self::Valid => write!(f, "valid"),
            Self::Invalid => write!(f, "invalid"),
            Self::Deactivated => write!(f, "deactivated"),
            Self::Expired => write!(f, "expired"),
            Self::Revoked => write!(f, "revoked"),
        }
    }
}

// ── Challenge (RFC 8555 §7.1.5, §8) ─────────────────────────────────────────

/// Validated ACME challenge token (RFC 8555 §8.1).
///
/// Tokens are emitted by the CA and echoed back to it inside path components
/// (HTTP-01 well-known URL), DNS labels, and filesystem paths. A malformed
/// or malicious token (path-traversal sequences, NULs, whitespace) would
/// escape every one of those contexts. This newtype enforces the RFC
/// `[A-Za-z0-9_-]{1,128}` base64url alphabet at every construction site:
/// invalid tokens cannot be represented, so callers cannot forget to
/// validate.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub(crate) struct ChallengeToken(String);

/// Maximum accepted token length. Real ACME tokens are ~43 base64url chars
/// (32 random bytes); RFC 8555 does not fix an upper bound, so we apply a
/// defensive cap to prevent unbounded log/path growth.
const MAX_CHALLENGE_TOKEN_LEN: usize = 128;

impl ChallengeToken {
    /// Validate a challenge token against the base64url alphabet `[A-Za-z0-9_-]`.
    ///
    /// # Errors
    ///
    /// Fails if `text` is empty, longer than 128 bytes, or contains any byte
    /// outside `[A-Za-z0-9_-]`.
    pub(crate) fn parse(text: &str) -> Result<Self> {
        if text.is_empty() {
            bail!("ACME challenge token is empty");
        }
        if text.len() > MAX_CHALLENGE_TOKEN_LEN {
            bail!(
                "ACME challenge token is {} bytes; refusing (max {MAX_CHALLENGE_TOKEN_LEN})",
                text.len()
            );
        }
        for byte in text.as_bytes() {
            let ok = matches!(byte, b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_');
            if !ok {
                bail!(
                    "ACME challenge token contains invalid character {:?}; \
                     expected base64url alphabet [A-Za-z0-9_-]",
                    char::from(*byte)
                );
            }
        }
        Ok(Self(text.to_owned()))
    }

    /// Borrow the validated token string.
    pub(crate) fn as_str(&self) -> &str {
        &self.0
    }
}

impl Display for ChallengeToken {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl TryFrom<String> for ChallengeToken {
    type Error = anyhow::Error;
    fn try_from(text: String) -> Result<Self> {
        Self::parse(&text)
    }
}

impl From<ChallengeToken> for String {
    #[inline]
    fn from(token: ChallengeToken) -> Self {
        token.0
    }
}

/// Challenge object attached to an authorization (RFC 8555 §7.1.5).
#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
#[expect(
    dead_code,
    reason = "RFC 8555 wire shape; unread fields kept for forward-compat"
)]
#[expect(
    clippy::struct_field_names,
    reason = "the names follow the JSON fields of RFC 8555"
)]
pub(crate) struct Challenge {
    /// Challenge type, deserialized from the JSON key `type`.
    #[serde(rename = "type")]
    pub challenge_type: ChallengeType,
    /// URL used to respond to the challenge.
    pub url: url::Url,
    /// Challenge status (`pending`, `processing`, `valid`, or `invalid`).
    pub status: ChallengeStatus,
    /// Validation timestamp in RFC 3339 format, if the CA reported one.
    pub validated: Option<String>,
    /// Challenge token, if the challenge type provides one.
    pub token: Option<ChallengeToken>,
    /// Error details when validation failed.
    pub error: Option<AcmeError>,
    /// For dns-persist-01: issuer domain names provided by the CA.
    #[serde(default)]
    pub issuer_domain_names: Option<Vec<String>>,
}

/// Lifecycle status of an ACME challenge.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub(crate) enum ChallengeStatus {
    /// Challenge has not been attempted.
    Pending,
    /// The CA is validating the challenge.
    Processing,
    /// Challenge validation succeeded.
    Valid,
    /// Challenge validation failed.
    Invalid,
}

impl Display for ChallengeStatus {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        match self {
            Self::Pending => write!(f, "pending"),
            Self::Processing => write!(f, "processing"),
            Self::Valid => write!(f, "valid"),
            Self::Invalid => write!(f, "invalid"),
        }
    }
}

// ── Pre-Authorization (RFC 8555 §7.4.1) ─────────────────────────────────────

/// Request body for `newAuthz` pre-authorization (RFC 8555 §7.4.1).
#[derive(Debug, Serialize)]
pub(crate) struct NewAuthorizationRequest {
    /// Identifier to pre-authorize.
    pub identifier: Identifier,
}

// ── Finalize (RFC 8555 §7.4) ────────────────────────────────────────────────

/// Request body for order finalization (RFC 8555 §7.4).
#[derive(Debug, Serialize)]
pub(crate) struct FinalizeRequest {
    /// Base64url-encoded DER CSR (unpadded).
    pub csr: String,
}

// ── Error (RFC 8555 §6.7, RFC 7807) ─────────────────────────────────────────

/// Canonical RFC 8555 §6.7 ACME error type URN.
///
/// Wire format is the full URN `urn:ietf:params:acme:error:<kind>`.
/// The 24 standard kinds map to named variants; CA-specific or
/// post-RFC-8555 extensions deserialize as [`AcmeErrorType::Unknown`]
/// carrying the verbatim wire string (forward-compat per RFC 8555
/// §6.7's "Other error types MAY also be used" clause).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(from = "String", into = "String")]
pub(crate) enum AcmeErrorType {
    /// `accountDoesNotExist`: the request specified an account that does not exist.
    AccountDoesNotExist,
    /// RFC 9773 §5: the certificate named in `replaces` already has a
    /// replacement.
    AlreadyReplaced,
    /// `alreadyRevoked`: the certificate was already revoked.
    AlreadyRevoked,
    /// `badCSR`: the CSR is unacceptable (e.g. due to a short key).
    BadCsr,
    /// `badNonce`: the client sent an unacceptable anti-replay nonce (e.g. invalid or reused).
    BadNonce,
    /// `badPublicKey`: the JWS was signed by a public key the CA does not support.
    BadPublicKey,
    /// `badRevocationReason`: the revocation reason is unsupported or disallowed.
    BadRevocationReason,
    /// `badSignatureAlgorithm`: the JWS signature algorithm is unsupported.
    BadSignatureAlgorithm,
    /// `caa`: CAA records forbid issuance for the identifier.
    Caa,
    /// `compound`: multiple errors occurred; see the subproblems.
    Compound,
    /// `connection`: the CA could not connect to the validation target.
    Connection,
    /// `dns`: there was a problem with a DNS query during identifier validation.
    Dns,
    /// `externalAccountRequired`: the request must include the `externalAccountBinding` field.
    ExternalAccountRequired,
    /// `incorrectResponse`: the client's challenge response was incorrect.
    IncorrectResponse,
    /// `invalidContact`: a contact URL for an account was invalid.
    InvalidContact,
    /// `malformed`: the request message was malformed.
    Malformed,
    /// `orderNotReady`: the request attempted to finalize an order that is not ready to be finalized.
    OrderNotReady,
    /// `rateLimited`: the client exceeded a CA rate limit.
    RateLimited,
    /// `rejectedIdentifier`: the CA will not issue for an identifier.
    RejectedIdentifier,
    /// `serverInternal`: the CA suffered an internal error.
    ServerInternal,
    /// `tls`: the CA received a TLS error during validation.
    Tls,
    /// `unauthorized`: the client lacks sufficient authorization.
    Unauthorized,
    /// `unsupportedContact`: a contact URL scheme is unsupported.
    UnsupportedContact,
    /// `unsupportedIdentifier`: the CA does not support an identifier type.
    UnsupportedIdentifier,
    /// `userActionRequired`: the CA requires the client to visit a problem-specific `instance` URL and take the actions described there.
    UserActionRequired,
    /// Catch-all for CA-specific or post-RFC-8555 error URIs (e.g.
    /// RFC 8739 auto-renewal errors, RFC 9799 onionCAARequired). The
    /// inner string is the verbatim wire URN; round-trips losslessly.
    Unknown(String),
}

/// Common prefix of every RFC 8555 §6.7 ACME error type URN.
const ACME_ERROR_URN_PREFIX: &str = "urn:ietf:params:acme:error:";

impl AcmeErrorType {
    /// `true` if this is the RFC 8555 §6.5 `badNonce` error, which
    /// callers must treat specially (retry the request with a fresh
    /// nonce instead of bubbling up).
    pub(crate) const fn is_bad_nonce(&self) -> bool {
        matches!(self, Self::BadNonce)
    }

    /// `true` if the CA says why it refuses a request, so it did not carry it
    /// out. After `serverInternal` or an unknown error, nobody can tell.
    pub(crate) const fn is_clear_refusal(&self) -> bool {
        !matches!(self, Self::ServerInternal | Self::Unknown(_))
    }

    /// Verbatim wire URN — lossless, and what serialization emits.
    ///
    /// Must NOT route through `Display`: that scrubs `Unknown` and would make
    /// the wire round-trip lossy.
    fn wire(&self) -> Cow<'_, str> {
        let kind = match self {
            Self::AccountDoesNotExist => "accountDoesNotExist",
            Self::AlreadyReplaced => "alreadyReplaced",
            Self::AlreadyRevoked => "alreadyRevoked",
            Self::BadCsr => "badCSR",
            Self::BadNonce => "badNonce",
            Self::BadPublicKey => "badPublicKey",
            Self::BadRevocationReason => "badRevocationReason",
            Self::BadSignatureAlgorithm => "badSignatureAlgorithm",
            Self::Caa => "caa",
            Self::Compound => "compound",
            Self::Connection => "connection",
            Self::Dns => "dns",
            Self::ExternalAccountRequired => "externalAccountRequired",
            Self::IncorrectResponse => "incorrectResponse",
            Self::InvalidContact => "invalidContact",
            Self::Malformed => "malformed",
            Self::OrderNotReady => "orderNotReady",
            Self::RateLimited => "rateLimited",
            Self::RejectedIdentifier => "rejectedIdentifier",
            Self::ServerInternal => "serverInternal",
            Self::Tls => "tls",
            Self::Unauthorized => "unauthorized",
            Self::UnsupportedContact => "unsupportedContact",
            Self::UnsupportedIdentifier => "unsupportedIdentifier",
            Self::UserActionRequired => "userActionRequired",
            Self::Unknown(text) => return Cow::Borrowed(text),
        };
        Cow::Owned(format!("{ACME_ERROR_URN_PREFIX}{kind}"))
    }
}

impl Display for AcmeErrorType {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        // Identity on the known URNs (all printable ASCII); scrubs `Unknown`.
        f.write_str(&untrusted_inline(&self.wire()))
    }
}

impl From<AcmeErrorType> for String {
    #[inline]
    fn from(kind: AcmeErrorType) -> Self {
        kind.wire().into_owned()
    }
}

impl From<String> for AcmeErrorType {
    fn from(text: String) -> Self {
        match text.strip_prefix(ACME_ERROR_URN_PREFIX) {
            Some("accountDoesNotExist") => Self::AccountDoesNotExist,
            Some("alreadyReplaced") => Self::AlreadyReplaced,
            Some("alreadyRevoked") => Self::AlreadyRevoked,
            Some("badCSR") => Self::BadCsr,
            Some("badNonce") => Self::BadNonce,
            Some("badPublicKey") => Self::BadPublicKey,
            Some("badRevocationReason") => Self::BadRevocationReason,
            Some("badSignatureAlgorithm") => Self::BadSignatureAlgorithm,
            Some("caa") => Self::Caa,
            Some("compound") => Self::Compound,
            Some("connection") => Self::Connection,
            Some("dns") => Self::Dns,
            Some("externalAccountRequired") => Self::ExternalAccountRequired,
            Some("incorrectResponse") => Self::IncorrectResponse,
            Some("invalidContact") => Self::InvalidContact,
            Some("malformed") => Self::Malformed,
            Some("orderNotReady") => Self::OrderNotReady,
            Some("rateLimited") => Self::RateLimited,
            Some("rejectedIdentifier") => Self::RejectedIdentifier,
            Some("serverInternal") => Self::ServerInternal,
            Some("tls") => Self::Tls,
            Some("unauthorized") => Self::Unauthorized,
            Some("unsupportedContact") => Self::UnsupportedContact,
            Some("unsupportedIdentifier") => Self::UnsupportedIdentifier,
            Some("userActionRequired") => Self::UserActionRequired,
            _ => Self::Unknown(text),
        }
    }
}

/// Problem document returned by the CA on an ACME error (RFC 8555 §6.7, RFC 7807).
#[derive(Debug, Deserialize)]
pub(crate) struct AcmeError {
    /// Error type URN, deserialized from the JSON key `type`; `None` when the
    /// field is absent (e.g. non-ACME problem documents).
    #[serde(rename = "type")]
    pub error_type: Option<AcmeErrorType>,
    /// Human-readable error description.
    pub detail: Option<String>,
    /// HTTP status code included in the problem document.
    pub status: Option<u16>,
    /// Detailed subproblems for `compound` errors (each may carry an identifier).
    pub subproblems: Option<Vec<Subproblem>>,
}

/// Cap on rendered subproblems: each carries CA-controlled text, so an
/// unbounded list would defeat the per-field cap.
const MAX_RENDERED_SUBPROBLEMS: usize = 10;

impl Display for AcmeError {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        if let Some(detail) = &self.detail {
            write!(f, "{}", untrusted_inline(detail))?;
        }
        if let Some(error_type) = &self.error_type {
            write!(f, " ({error_type})")?;
        }
        if let Some(status) = self.status {
            write!(f, " [status={status}]")?;
        }
        if let Some(subs) = &self.subproblems
            && !subs.is_empty()
        {
            write!(f, "; subproblems:")?;
            for sp in subs.iter().take(MAX_RENDERED_SUBPROBLEMS) {
                write!(f, " [{}", sp.error_type)?;
                // Validated `DnsName` / `IpAddr` — safe verbatim, unlike its siblings.
                if let Some(id) = &sp.identifier {
                    write!(f, " {}={id}", id.type_str())?;
                }
                if let Some(explanation) = &sp.detail {
                    write!(f, ": {}", untrusted_inline(explanation))?;
                }
                write!(f, "]")?;
            }
            if let Some(extra) = subs.len().checked_sub(MAX_RENDERED_SUBPROBLEMS)
                && extra > 0
            {
                write!(f, " … and {extra} more")?;
            }
        }
        Ok(())
    }
}

/// One entry of an `AcmeError`'s `subproblems` list.
#[derive(Debug, Deserialize)]
pub(crate) struct Subproblem {
    /// Error type URN, deserialized from the JSON key `type`.
    #[serde(rename = "type")]
    pub error_type: AcmeErrorType,
    /// Human-readable description of this subproblem.
    pub detail: Option<String>,
    /// Identifier this subproblem applies to, if given.
    pub identifier: Option<Identifier>,
}

// ── Certificate revocation (RFC 8555 §7.6) ──────────────────────────────────

// ── ACME Renewal Information (RFC 9773) ──────────────────────────────────────

/// ARI renewal info response (RFC 9773 §4.2).
#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct RenewalInfo {
    /// Window within which the client should renew.
    pub suggested_window: RenewalInfoWindow,
    /// Optional URL explaining the renewal suggestion.
    #[serde(
        default,
        rename = "explanationURL",
        skip_serializing_if = "Option::is_none"
    )]
    pub explanation_url: Option<String>,
}

impl RenewalInfo {
    /// Validate the suggested window per RFC 9773 §4.2: both endpoints MUST
    /// be RFC 3339 timestamps and `end` MUST be strictly after `start`.
    ///
    /// Both endpoints are CA-controlled text (RFC 9773's `suggestedWindow` is
    /// server-supplied), so every interpolation below routes through
    /// [`crate::sanitize::untrusted_inline`] before reaching a `tracing::warn!`
    /// or `bail!` message — this was previously the one CA-text render in this
    /// class of sink that did not.
    ///
    /// # Errors
    ///
    /// Fails if `suggestedWindow.start` or `.end` is not a valid RFC 3339
    /// timestamp, or if `end` is not strictly after `start`.
    pub(crate) fn validate_window(&self) -> Result<()> {
        use anyhow::Context as _;
        let start = time::OffsetDateTime::parse(&self.suggested_window.start, &Rfc3339)
            .with_context(|| {
                format!(
                    "ARI suggestedWindow.start is not a valid RFC 3339 timestamp: {}",
                    untrusted_inline(&self.suggested_window.start)
                )
            })?;
        let end = time::OffsetDateTime::parse(&self.suggested_window.end, &Rfc3339).with_context(
            || {
                format!(
                    "ARI suggestedWindow.end is not a valid RFC 3339 timestamp: {}",
                    untrusted_inline(&self.suggested_window.end)
                )
            },
        )?;
        if end <= start {
            anyhow::bail!(
                "ARI suggestedWindow violates RFC 9773 §4.2: end ({}) must be strictly after start ({})",
                untrusted_inline(&self.suggested_window.end),
                untrusted_inline(&self.suggested_window.start),
            );
        }
        Ok(())
    }
}

/// Time window within which the client should attempt renewal.
#[derive(Debug, Deserialize)]
pub(crate) struct RenewalInfoWindow {
    /// Window start as an RFC 3339 timestamp.
    pub start: String,
    /// Window end as an RFC 3339 timestamp.
    pub end: String,
}

// ── Certificate revocation (RFC 8555 §7.6) ──────────────────────────────────

/// Request body for certificate revocation (RFC 8555 §7.6).
#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct RevokeCertRequest {
    /// Base64url-encoded DER certificate (unpadded).
    pub certificate: String,
    /// RFC 5280 §5.3.1 revocation reason code; `None` omits the field.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reason: Option<u8>,
}

#[cfg(test)]
mod tests {
    #![expect(
        clippy::missing_errors_doc,
        clippy::missing_panics_doc,
        clippy::panic_in_result_fn,
        reason = "a test fails by panicking and has no published docs"
    )]
    use super::*;

    #[test]
    fn challenge_type_roundtrips_through_string_for_known_variants() -> Result<()> {
        for (variant, wire) in [
            (ChallengeType::Http01, "http-01"),
            (ChallengeType::Dns01, "dns-01"),
            (ChallengeType::TlsAlpn01, "tls-alpn-01"),
            (ChallengeType::DnsPersist01, "dns-persist-01"),
        ] {
            assert_eq!(variant.as_str(), wire);
            assert_eq!(ChallengeType::from(wire.to_owned()), variant);
            assert_eq!(ChallengeType::parse_strict(wire)?, variant);
        }
        Ok(())
    }

    #[test]
    fn challenge_type_preserves_unknown_via_from_string() {
        // Wire-side MUST tolerate unknown variants (forward-compat with future
        // RFCs); strict parser MUST reject them.
        let unknown = ChallengeType::from("custom-future-01".to_owned());
        assert_eq!(
            unknown,
            ChallengeType::Unknown("custom-future-01".to_owned())
        );
        assert_eq!(unknown.as_str(), "custom-future-01");
        assert!(
            ChallengeType::parse_strict("custom-future-01").is_err(),
            "must fail"
        );
    }

    #[test]
    fn challenge_type_serde_roundtrip_through_json() -> Result<()> {
        let j = serde_json::to_string(&ChallengeType::DnsPersist01)?;
        assert_eq!(j, "\"dns-persist-01\"");
        let parsed: ChallengeType = serde_json::from_str("\"dns-01\"")?;
        assert_eq!(parsed, ChallengeType::Dns01);
        let unknown: ChallengeType = serde_json::from_str("\"future-02\"")?;
        assert_eq!(unknown, ChallengeType::Unknown("future-02".to_owned()));
        Ok(())
    }

    #[test]
    fn dns_normalize_lowercases_and_strips_trailing_dot() -> Result<()> {
        assert_eq!(validate_and_normalize_dns("EXAMPLE.com.")?, "example.com");
        Ok(())
    }

    #[test]
    fn dns_normalize_idn_to_punycode() -> Result<()> {
        assert_eq!(
            validate_and_normalize_dns("caf\u{e9}.example")?,
            "xn--caf-dma.example"
        );
        Ok(())
    }

    #[test]
    fn dns_normalize_accepts_simple_wildcard() -> Result<()> {
        assert_eq!(
            validate_and_normalize_dns("*.example.com")?,
            "*.example.com"
        );
        Ok(())
    }

    #[test]
    fn dns_normalize_rejects_double_wildcard() {
        assert!(
            validate_and_normalize_dns("**.example.com").is_err(),
            "must fail"
        );
    }

    #[test]
    fn dns_normalize_rejects_non_leftmost_wildcard() {
        assert!(
            validate_and_normalize_dns("foo.*.example.com").is_err(),
            "must fail"
        );
    }

    #[test]
    fn dns_normalize_rejects_bare_wildcard_dot() {
        assert!(validate_and_normalize_dns("*.").is_err(), "must fail");
    }

    #[test]
    fn dns_normalize_rejects_empty() {
        assert!(validate_and_normalize_dns("").is_err(), "must fail");
        assert!(validate_and_normalize_dns(".").is_err(), "must fail");
    }

    #[test]
    fn from_str_auto_routes_ip_vs_dns() -> Result<()> {
        let ip = Identifier::from_str_auto("1.2.3.4")?;
        assert!(ip.is_ip());
        let dns = Identifier::from_str_auto("Example.COM")?;
        assert!(!dns.is_ip());
        assert_eq!(dns.value_str(), "example.com");
        Ok(())
    }

    #[test]
    fn from_str_auto_strips_balanced_ipv6_brackets() -> Result<()> {
        let id = Identifier::from_str_auto("[2001:db8::1]")?;
        assert!(id.is_ip());
        assert_eq!(id.value_str(), "2001:db8::1");

        let bare = Identifier::from_str_auto("::1")?;
        assert!(bare.is_ip());
        assert_eq!(bare.value_str(), "::1");
        Ok(())
    }

    #[test]
    fn from_str_auto_rejects_unbalanced_brackets() {
        for value in ["[2001:db8::1", "2001:db8::1]", "[", "]", "[example.com"] {
            let err = Identifier::from_str_auto(value)
                .err()
                .map_or_default(|error| error.to_string());
            assert!(
                err.contains("unbalanced IPv6 brackets"),
                "expected unbalanced-bracket rejection for {value:?}, got {err:?}"
            );
        }
    }

    #[test]
    fn from_str_auto_rejects_bracketed_non_ip() {
        assert!(
            Identifier::from_str_auto("[example.com]").is_err(),
            "must fail"
        );
    }

    #[test]
    fn server_identifier_accepts_normalized_dns() -> Result<()> {
        let id = Identifier::dns("example.com")?;
        assert!(validate_server_identifier(&id).is_ok(), "must succeed");
        Ok(())
    }

    #[test]
    fn dns_constructor_normalizes_uppercase() -> Result<()> {
        let id = Identifier::dns("Example.COM")?;
        assert_eq!(id.value_str(), "example.com");
        Ok(())
    }

    #[test]
    fn dns_constructor_rejects_dig_flag_injection() {
        assert!(Identifier::dns("-X").is_err(), "must fail");
    }

    #[test]
    fn dns_constructor_rejects_shell_metacharacters() {
        assert!(Identifier::dns("foo;rm -rf /").is_err(), "must fail");
    }

    #[test]
    fn server_identifier_accepts_valid_ip() -> Result<()> {
        let id = Identifier::ip("192.0.2.1")?;
        assert!(validate_server_identifier(&id).is_ok(), "must succeed");
        Ok(())
    }

    #[test]
    fn ip_constructor_rejects_invalid_input() {
        assert!(Identifier::ip("not-an-ip").is_err(), "must fail");
    }

    #[test]
    fn deserialize_rejects_invalid_ip() {
        let bad = r#"{"type":"ip","value":"not-an-ip"}"#;
        assert!(
            serde_json::from_str::<Identifier>(bad).is_err(),
            "must fail"
        );
    }

    #[test]
    fn deserialize_rejects_unknown_type() {
        let bad = r#"{"type":"evil","value":"anything"}"#;
        assert!(
            serde_json::from_str::<Identifier>(bad).is_err(),
            "must fail"
        );
    }

    #[test]
    fn deserialize_rejects_unnormalized_dns() {
        let bad = r#"{"type":"dns","value":"Example.COM"}"#;
        assert!(
            serde_json::from_str::<Identifier>(bad).is_err(),
            "must fail"
        );
    }

    #[test]
    fn deserialize_accepts_canonical_dns() -> Result<()> {
        let ok = r#"{"type":"dns","value":"example.com"}"#;
        let id: Identifier = serde_json::from_str(ok)?;
        assert!(matches!(&id, Identifier::Dns(n) if n.as_str() == "example.com"));
        Ok(())
    }

    #[test]
    fn deserialize_accepts_ipv4() -> Result<()> {
        let ok = r#"{"type":"ip","value":"192.0.2.1"}"#;
        let id: Identifier = serde_json::from_str(ok)?;
        assert!(matches!(id, Identifier::Ip(_)));
        assert_eq!(id.value_str(), "192.0.2.1");
        Ok(())
    }

    #[test]
    fn serialize_round_trip_preserves_wire_format() -> Result<()> {
        let id = Identifier::dns("example.com")?;
        let json = serde_json::to_string(&id)?;
        assert_eq!(json, r#"{"type":"dns","value":"example.com"}"#);
        let ip = Identifier::ip("192.0.2.1")?;
        let ip_json = serde_json::to_string(&ip)?;
        assert_eq!(ip_json, r#"{"type":"ip","value":"192.0.2.1"}"#);
        Ok(())
    }

    #[test]
    fn dns_normalize_rejects_label_with_leading_or_trailing_dash() {
        assert!(
            validate_and_normalize_dns("foo-.example").is_err(),
            "must fail"
        );
        assert!(
            validate_and_normalize_dns("foo.-bar.example").is_err(),
            "must fail"
        );
    }

    #[test]
    fn dns_normalize_rejects_empty_label() {
        assert!(
            validate_and_normalize_dns("foo..example").is_err(),
            "must fail"
        );
    }

    #[test]
    fn dns_normalize_rejects_label_over_63_chars() {
        let long = "a".repeat(64);
        assert!(
            validate_and_normalize_dns(&format!("{long}.example")).is_err(),
            "must fail"
        );
    }

    #[test]
    fn m3_cert_identifier_ldh_only() -> Result<()> {
        assert!(
            validate_and_normalize_dns("_acme-challenge.example.com").is_err(),
            "must fail"
        );
        assert!(
            validate_and_normalize_dns("_bad.example.com").is_err(),
            "must fail"
        );
        assert!(
            validate_and_normalize_dns("a_b.example.com").is_err(),
            "must fail"
        );
        assert!(
            DnsName::parse("_acme-challenge.example.com").is_err(),
            "must fail"
        );
        assert!(
            DnsName::parse_canonical("_acme-challenge.example.com").is_err(),
            "must fail"
        );
        assert_eq!(validate_and_normalize_dns("example.com")?, "example.com");
        Ok(())
    }

    #[test]
    fn m3_record_name_allows_acme_underscore() -> Result<()> {
        assert_eq!(
            validate_and_normalize_record_name("_acme-challenge.example.com")?,
            "_acme-challenge.example.com"
        );
        assert_eq!(
            validate_and_normalize_record_name("_validation-persist.example.com")?,
            "_validation-persist.example.com"
        );
        assert_eq!(
            DnsName::parse_record_name("_acme-challenge.example.com")?.as_str(),
            "_acme-challenge.example.com"
        );
        Ok(())
    }

    #[test]
    fn acme_error_display_includes_subproblems_and_status() -> Result<()> {
        let err = AcmeError {
            error_type: Some(AcmeErrorType::RejectedIdentifier),
            detail: Some("Some identifiers were rejected".into()),
            status: Some(400),
            subproblems: Some(vec![
                Subproblem {
                    error_type: AcmeErrorType::Malformed,
                    detail: Some("DNS name has wildcard".into()),
                    identifier: Some(Identifier::dns("*.evil.example")?),
                },
                Subproblem {
                    error_type: AcmeErrorType::InvalidContact,
                    detail: None,
                    identifier: None,
                },
            ]),
        };
        let text = format!("{err}");
        assert!(text.contains("Some identifiers were rejected"));
        assert!(text.contains("rejectedIdentifier"));
        assert!(text.contains("status=400"));
        assert!(text.contains("dns=*.evil.example"));
        assert!(text.contains("DNS name has wildcard"));
        assert!(text.contains("invalidContact"));
        Ok(())
    }

    #[test]
    fn acme_error_display_empty_subproblems_omitted() {
        let err = AcmeError {
            error_type: Some(AcmeErrorType::BadNonce),
            detail: Some("Bad nonce".into()),
            status: None,
            subproblems: Some(vec![]),
        };
        let text = format!("{err}");
        assert!(!text.contains("subproblems"));
    }

    #[test]
    fn acme_error_type_serde_roundtrip_standard() -> Result<()> {
        let json = "\"urn:ietf:params:acme:error:badNonce\"";
        let parsed: AcmeErrorType = serde_json::from_str(json)?;
        assert_eq!(parsed, AcmeErrorType::BadNonce);
        assert!(parsed.is_bad_nonce());
        assert_eq!(serde_json::to_string(&parsed)?, json);
        Ok(())
    }

    #[test]
    fn acme_error_type_serde_unknown_roundtrip_lossless() -> Result<()> {
        let json = "\"urn:ietf:params:acme:error:onionCAARequired\"";
        let parsed: AcmeErrorType = serde_json::from_str(json)?;
        assert_eq!(
            parsed,
            AcmeErrorType::Unknown("urn:ietf:params:acme:error:onionCAARequired".into())
        );
        assert!(!parsed.is_bad_nonce());
        assert_eq!(serde_json::to_string(&parsed)?, json);
        Ok(())
    }

    #[test]
    fn acme_error_type_serde_non_acme_urn_preserved() -> Result<()> {
        let json = "\"urn:example:custom-error\"";
        let parsed: AcmeErrorType = serde_json::from_str(json)?;
        assert_eq!(
            parsed,
            AcmeErrorType::Unknown("urn:example:custom-error".into())
        );
        assert_eq!(serde_json::to_string(&parsed)?, json);
        Ok(())
    }

    #[test]
    fn challenge_token_parse_accepts_base64url() -> Result<()> {
        let token = ChallengeToken::parse("LoqXcYV8q5ONbJQxbmR7SCTNo3tiAXDfowyjxAjEuX0")?;
        assert_eq!(
            token.as_str(),
            "LoqXcYV8q5ONbJQxbmR7SCTNo3tiAXDfowyjxAjEuX0"
        );
        Ok(())
    }

    #[test]
    fn challenge_token_parse_rejects_empty() {
        assert!(ChallengeToken::parse("").is_err(), "must fail");
    }

    #[test]
    fn challenge_token_parse_rejects_path_traversal() {
        assert!(
            ChallengeToken::parse("../../etc/passwd").is_err(),
            "must fail"
        );
        assert!(ChallengeToken::parse("a/b").is_err(), "must fail");
        assert!(ChallengeToken::parse("a\\b").is_err(), "must fail");
    }

    #[test]
    fn challenge_token_parse_rejects_oversize() {
        let big = "a".repeat(129);
        assert!(ChallengeToken::parse(&big).is_err(), "must fail");
        let max = "a".repeat(128);
        assert!(ChallengeToken::parse(&max).is_ok(), "must succeed");
    }

    #[test]
    fn challenge_token_parse_rejects_non_base64url_chars() {
        for bad in ["a b", "a+b", "a=b", "a.b", "a\nb", "a\0b"] {
            assert!(
                ChallengeToken::parse(bad).is_err(),
                "token {bad:?} should be rejected"
            );
        }
    }

    #[test]
    fn challenge_token_serde_wire_validation() -> Result<()> {
        let parsed: ChallengeToken = serde_json::from_str("\"abc-DEF_123\"")?;
        assert_eq!(parsed.as_str(), "abc-DEF_123");
        assert!(
            serde_json::from_str::<ChallengeToken>("\"bad/token\"").is_err(),
            "must fail"
        );
        assert!(
            serde_json::from_str::<ChallengeToken>("\"\"").is_err(),
            "must fail"
        );
        Ok(())
    }

    // ── E1 / E2 rendering guards ────────────────────────────────────────

    const HOSTILE: &str = "\u{1b}[2J\u{1b}[31mSPOOFED\u{1b}[0m\rOVERWRITE\u{7}";

    fn has_control_bytes(text: &str) -> bool {
        text.bytes().any(|byte| byte < 0x20 || byte == 0x7f)
    }

    #[test]
    fn e1_unknown_challenge_type_display_is_scrubbed_but_as_str_is_lossless() {
        let ct = ChallengeType::from(HOSTILE.to_owned());
        assert!(
            !has_control_bytes(&ct.to_string()),
            "Display must scrub: {:?}",
            ct.to_string()
        );
        // as_str feeds equality and the ACME_CHALLENGE_TYPE hook value, so it
        // must keep the verbatim wire bytes.
        assert_eq!(ct.as_str(), HOSTILE);
        assert_eq!(
            serde_json::to_string(&ct).unwrap_or_default(),
            serde_json::to_string(HOSTILE).unwrap_or_default(),
            "serialization stays lossless"
        );
    }

    #[test]
    fn e1_unknown_error_type_display_is_scrubbed_but_roundtrip_is_lossless() -> Result<()> {
        let raw = format!("urn:ietf:params:acme:error:{HOSTILE}");
        let ty = AcmeErrorType::from(raw.clone());
        assert!(!has_control_bytes(&ty.to_string()), "Display must scrub");
        assert_eq!(
            serde_json::to_string(&ty)?,
            serde_json::to_string(&raw)?,
            "wire round-trip stays lossless"
        );
        Ok(())
    }

    #[test]
    fn e2_acme_error_display_scrubs_and_caps_detail() {
        let err = AcmeError {
            error_type: Some(AcmeErrorType::Malformed),
            detail: Some(format!("{HOSTILE}{}", "A".repeat(5000))),
            status: Some(400),
            subproblems: None,
        };
        let text = err.to_string();
        assert!(!has_control_bytes(&text), "control bytes must not survive");
        assert!(
            text.contains("truncated"),
            "oversize detail must be capped: {text}"
        );
        assert!(
            !text.contains(&"A".repeat(2000)),
            "flood must not be echoed"
        );
    }

    #[test]
    fn e2_acme_error_display_caps_the_subproblem_list() {
        let subproblems = (0_i32..25_i32)
            .map(|i| Subproblem {
                error_type: AcmeErrorType::Malformed,
                detail: Some(format!("sub{i}{HOSTILE}")),
                identifier: None,
            })
            .collect();
        let err = AcmeError {
            error_type: Some(AcmeErrorType::Compound),
            detail: Some("many problems".to_owned()),
            status: Some(400),
            subproblems: Some(subproblems),
        };
        let text = err.to_string();
        assert!(!has_control_bytes(&text));
        assert!(
            text.contains("\u{2026} and 15 more"),
            "list must be capped at 10: {text}"
        );
        assert!(
            text.contains("sub0"),
            "the first subproblems are kept: {text}"
        );
        assert!(!text.contains("sub10"), "beyond the cap is dropped: {text}");
    }

    // ── Wire-format contracts (RFC 8555 §6.7, RFC 1034) ─────────────────

    fn subproblems(n: usize) -> AcmeError {
        AcmeError {
            error_type: Some(AcmeErrorType::Compound),
            detail: None,
            status: None,
            subproblems: Some(
                (0..n)
                    .map(|i| Subproblem {
                        error_type: AcmeErrorType::Malformed,
                        detail: Some(format!("s{i}")),
                        identifier: None,
                    })
                    .collect(),
            ),
        }
    }

    #[test]
    fn acme_error_subproblem_overflow_note_appears_only_past_the_cap() {
        let at_cap = subproblems(MAX_RENDERED_SUBPROBLEMS).to_string();
        assert!(
            !at_cap.contains("\u{2026} and"),
            "exactly the cap renders no overflow note: {at_cap}"
        );
        let over = subproblems(MAX_RENDERED_SUBPROBLEMS + 1).to_string();
        assert!(
            over.contains("\u{2026} and 1 more"),
            "one past the cap: {over}"
        );
    }

    #[test]
    fn acme_error_type_maps_every_known_urn_in_both_directions() {
        use AcmeErrorType as Kind;
        let table: &[(&str, Kind)] = &[
            ("accountDoesNotExist", Kind::AccountDoesNotExist),
            ("alreadyReplaced", Kind::AlreadyReplaced),
            ("alreadyRevoked", Kind::AlreadyRevoked),
            ("badCSR", Kind::BadCsr),
            ("badNonce", Kind::BadNonce),
            ("badPublicKey", Kind::BadPublicKey),
            ("badRevocationReason", Kind::BadRevocationReason),
            ("badSignatureAlgorithm", Kind::BadSignatureAlgorithm),
            ("caa", Kind::Caa),
            ("compound", Kind::Compound),
            ("connection", Kind::Connection),
            ("dns", Kind::Dns),
            ("externalAccountRequired", Kind::ExternalAccountRequired),
            ("incorrectResponse", Kind::IncorrectResponse),
            ("invalidContact", Kind::InvalidContact),
            ("malformed", Kind::Malformed),
            ("orderNotReady", Kind::OrderNotReady),
            ("rateLimited", Kind::RateLimited),
            ("rejectedIdentifier", Kind::RejectedIdentifier),
            ("serverInternal", Kind::ServerInternal),
            ("tls", Kind::Tls),
            ("unauthorized", Kind::Unauthorized),
            ("unsupportedContact", Kind::UnsupportedContact),
            ("unsupportedIdentifier", Kind::UnsupportedIdentifier),
            ("userActionRequired", Kind::UserActionRequired),
        ];
        assert_eq!(
            table.len(),
            25,
            "24 from RFC 8555 \u{a7}6.7, 1 from RFC 9773"
        );

        for (kind, variant) in table {
            let urn = format!("{ACME_ERROR_URN_PREFIX}{kind}");
            assert_eq!(&AcmeErrorType::from(urn.clone()), variant, "parsing {urn}");
            assert_eq!(String::from(variant.clone()), urn, "rendering {kind}");
            assert_eq!(variant.to_string(), urn, "display {kind}");
        }
    }

    #[test]
    fn status_enums_display_their_wire_forms() {
        for (got, want) in [
            (AccountStatus::Valid.to_string(), "valid"),
            (AccountStatus::Deactivated.to_string(), "deactivated"),
            (AccountStatus::Revoked.to_string(), "revoked"),
            (OrderStatus::Pending.to_string(), "pending"),
            (OrderStatus::Ready.to_string(), "ready"),
            (OrderStatus::Processing.to_string(), "processing"),
            (OrderStatus::Valid.to_string(), "valid"),
            (OrderStatus::Invalid.to_string(), "invalid"),
            (AuthorizationStatus::Pending.to_string(), "pending"),
            (AuthorizationStatus::Valid.to_string(), "valid"),
            (AuthorizationStatus::Invalid.to_string(), "invalid"),
            (AuthorizationStatus::Deactivated.to_string(), "deactivated"),
            (AuthorizationStatus::Expired.to_string(), "expired"),
            (AuthorizationStatus::Revoked.to_string(), "revoked"),
            (ChallengeStatus::Pending.to_string(), "pending"),
            (ChallengeStatus::Processing.to_string(), "processing"),
            (ChallengeStatus::Valid.to_string(), "valid"),
            (ChallengeStatus::Invalid.to_string(), "invalid"),
            (ChallengeType::Http01.to_string(), "http-01"),
            (ChallengeType::Dns01.to_string(), "dns-01"),
            (ChallengeType::TlsAlpn01.to_string(), "tls-alpn-01"),
            (ChallengeType::DnsPersist01.to_string(), "dns-persist-01"),
        ] {
            assert_eq!(got, want);
        }
    }

    #[test]
    fn newtype_accessors_expose_the_canonical_string() -> Result<()> {
        let name = DnsName::parse("Example.COM")?;
        assert_eq!(name.to_string(), "example.com");
        assert_eq!(<DnsName as AsRef<str>>::as_ref(&name), "example.com");
        assert_eq!(String::from(name), "example.com");

        let token = ChallengeToken::parse("abc-DEF_123")?;
        assert_eq!(token.to_string(), "abc-DEF_123");
        assert_eq!(String::from(token), "abc-DEF_123");

        let dns = Identifier::dns("example.com")?;
        assert_eq!(
            dns.as_dns().map(DnsName::as_str),
            Some("example.com"),
            "as_dns exposes the inner name"
        );
        assert!(
            Identifier::ip("192.0.2.1")?.as_dns().is_none(),
            "as_dns is None for IP identifiers"
        );
        Ok(())
    }

    #[test]
    fn dns_label_length_boundary_is_exactly_63_octets() {
        let ok = format!("{}.example", "a".repeat(63));
        assert!(
            validate_and_normalize_dns(&ok).is_ok(),
            "a 63-octet label is legal (RFC 1034 \u{a7}3.1)"
        );
        let bad = format!("{}.example", "a".repeat(64));
        assert!(validate_and_normalize_dns(&bad).is_err(), "64 exceeds it");
    }

    #[test]
    fn dns_total_length_boundary_is_exactly_253_octets() {
        let label = "a".repeat(63);
        let at_limit = format!("{label}.{label}.{label}.{}", "a".repeat(61));
        assert_eq!(at_limit.len(), 253);
        assert!(
            validate_and_normalize_dns(&at_limit).is_ok(),
            "253 octets is the documented maximum"
        );

        let over = format!("{label}.{label}.{label}.{}", "a".repeat(62));
        assert_eq!(over.len(), 254);
        assert!(validate_and_normalize_dns(&over).is_err(), "254 exceeds it");
    }
}

#[cfg(test)]
mod proptests {
    use super::{
        AcmeErrorType, ChallengeToken, Identifier, validate_and_normalize_dns,
        validate_and_normalize_record_name,
    };
    use proptest::collection;
    use proptest::prelude::*;

    fn arb_string() -> impl Strategy<Value = String> {
        collection::vec(any::<char>(), 0..80).prop_map(|chars| chars.into_iter().collect())
    }

    proptest! {
        #[test]
        fn dns_validation_never_panics(text in arb_string()) {
            drop(validate_and_normalize_dns(&text));
            drop(validate_and_normalize_record_name(&text));
        }

        #[test]
        fn identifier_auto_detection_never_panics(text in arb_string()) {
            let _unused = Identifier::from_str_auto(&text);
        }

        #[test]
        fn accepted_dns_is_idempotent(text in arb_string()) {
            if let Ok(once) = validate_and_normalize_dns(&text) {
                match validate_and_normalize_dns(&once) {
                    Ok(twice) => prop_assert_eq!(once, twice),
                    Err(error) => prop_assert!(false, "canonical form rejected: {}", error),
                }
            }
        }

        #[test]
        fn accepted_dns_is_ldh_lowercase(text in arb_string()) {
            if let Ok(out) = validate_and_normalize_dns(&text) {
                let body = out.strip_prefix("*.").unwrap_or(&out);
                prop_assert!(
                    body.chars().all(|symbol| symbol.is_ascii_lowercase()
                        || symbol.is_ascii_digit()
                        || symbol == '.'
                        || symbol == '-'),
                    "unexpected character in {:?}", out
                );
            }
        }

        #[test]
        fn challenge_token_accepts_exactly_the_base64url_alphabet(text in arb_string()) {
            let expected = !text.is_empty()
                && text.len() <= 128
                && text.bytes().all(|byte| byte.is_ascii_alphanumeric() || byte == b'-' || byte == b'_');
            prop_assert_eq!(ChallengeToken::parse(&text).is_ok(), expected);
        }

        // Locks the defect that the E2 work introduced and a unit test caught:
        // routing serialization through the scrubbing `Display` made this lossy.
        #[test]
        fn acme_error_type_wire_roundtrip_is_lossless(text in arb_string()) {
            let ty = AcmeErrorType::from(text.clone());
            prop_assert_eq!(String::from(ty), text);
        }
    }
}

#[cfg(test)]
mod new_account_request_tests {
    #![expect(
        clippy::missing_errors_doc,
        clippy::missing_panics_doc,
        clippy::panic_in_result_fn,
        reason = "a test fails by panicking and has no published docs"
    )]

    use super::NewAccountRequest;

    #[test]
    fn i6_registration_wire_format_is_unchanged() -> anyhow::Result<()> {
        // Locks the `Option<bool>` migration: existing callers must serialize
        // byte-identically to the pre-change `terms_of_service_agreed: bool`.
        let req = NewAccountRequest {
            terms_of_service_agreed: Some(true),
            contact: None,
            external_account_binding: None,
            only_return_existing: None,
        };
        assert_eq!(
            serde_json::to_string(&req)?,
            r#"{"termsOfServiceAgreed":true}"#
        );
        Ok(())
    }

    #[test]
    fn i6_lookup_omits_tos_and_sets_only_return_existing() -> anyhow::Result<()> {
        let req = NewAccountRequest {
            terms_of_service_agreed: None,
            contact: None,
            external_account_binding: None,
            only_return_existing: Some(true),
        };
        let json = serde_json::to_string(&req)?;
        assert_eq!(json, r#"{"onlyReturnExisting":true}"#);
        assert!(
            !json.contains("termsOfServiceAgreed"),
            "a lookup must never assert ToS agreement: {json}"
        );
        Ok(())
    }

    #[test]
    fn i6_registration_with_contact_keeps_field_order() -> anyhow::Result<()> {
        let req = NewAccountRequest {
            terms_of_service_agreed: Some(true),
            contact: Some(vec!["mailto:a@example.com".to_owned()]),
            external_account_binding: None,
            only_return_existing: None,
        };
        assert_eq!(
            serde_json::to_string(&req)?,
            r#"{"termsOfServiceAgreed":true,"contact":["mailto:a@example.com"]}"#
        );
        Ok(())
    }
}
