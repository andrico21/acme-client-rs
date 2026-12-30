//! Synchronous URL + identifier validators applied at every ingress
//! (CLI args, server-returned URLs in Directory/Order/Authorization).
//!
//! See module-level SSRF documentation in `client/mod.rs` for how this
//! layer composes with the connect-time `SsrfSafeResolver`.

use anyhow::{Context as _, Result, bail};
use core::net::IpAddr;
use tracing::warn;

use super::net_policy::{NetworkPolicy, TlsPolicy, is_private_or_special_ip};

/// Maximum URL byte-length accepted anywhere we talk to an ACME server.
///
/// Priority-1 (RFC contract): RFC 9110 §4.1 RECOMMENDS that senders and
/// recipients support URIs of at least 8000 octets in protocol elements.
/// We refuse anything beyond that as both an SSRF/log-spam guard and a
/// protocol-sanity check.
pub(super) const MAX_ACME_URL_LEN: usize = 8000;

/// Validate any URL the client is about to contact.
///
/// `tls = AllowHttpLoopback` permits plain `http://` for loopback hosts only
/// (matches historical `--insecure` semantics).
/// `net = AllowPrivate` permits private/loopback/link-local IP literals; it is
/// also implicitly granted when `tls = AllowHttpLoopback`.
///
/// Hostnames (non-literal) are NOT resolved here — that check happens
/// connect-time inside `SsrfSafeResolver`, which closes the DNS-rebinding
/// race that synchronous resolution would leave open.
///
/// # Errors
///
/// Fails if `url` exceeds `MAX_ACME_URL_LEN` bytes, is not parseable as a URL,
/// uses a scheme other than `http`/`https`, contains userinfo, uses `http`
/// when `tls` is `RequireHttps` or for a non-loopback host, or is an IP
/// literal that `is_private_or_special_ip` classifies as private/special when
/// `net` is `PublicOnly` and `tls` is `RequireHttps` (`AllowHttpLoopback`
/// implies `AllowPrivate`).
pub(crate) fn validate_acme_url(url: &str, tls: TlsPolicy, net: NetworkPolicy) -> Result<()> {
    if url.len() > MAX_ACME_URL_LEN {
        bail!(
            "URL exceeds {MAX_ACME_URL_LEN} octets ({} bytes); refusing",
            url.len()
        );
    }
    let parsed = reqwest::Url::parse(url).with_context(|| format!("invalid URL {url:?}"))?;
    let scheme = parsed.scheme();
    if scheme != "https" && scheme != "http" {
        bail!("URL must use https:// (got scheme {scheme:?}); refusing {url:?}");
    }
    // Priority-1 (RFC contract / phishing-shape defense): RFC 9110 §4.2.4
    // says senders MUST NOT generate `userinfo` in http/https URI references
    // and recipients SHOULD treat userinfo from untrusted sources as an error.
    if !parsed.username().is_empty() || parsed.password().is_some() {
        bail!("URL must not contain userinfo (user:pass@host); refusing {url:?}");
    }
    let host = parsed.host_str().unwrap_or("");
    // Invariant: IPv6 zone-id hosts (`[fe80::1%25eth0]`, raw-`%` form) cannot reach
    // this bracket-trim path — `url::Url::parse` rejects them with "invalid IPv6
    // address" before validate_acme_url runs, so the trim is a pure literal-IP shape.
    let host_ip: Option<IpAddr> = host
        .trim_start_matches('[')
        .trim_end_matches(']')
        .parse()
        .ok();
    let is_loopback_host =
        host_ip.map_or_else(|| matches!(host, "localhost"), |ip| ip.is_loopback());
    if scheme == "http" {
        if tls == TlsPolicy::RequireHttps {
            bail!(
                "URL must use https:// (RFC 8555 §6.1). Got http:// for {url:?}. \
                 Pass --insecure only for local testing against a loopback ACME server."
            );
        }
        if !is_loopback_host {
            bail!(
                "--insecure with http:// is only allowed for loopback hosts \
                 (127.0.0.1, ::1, localhost); got host {host:?} in {url:?}"
            );
        }
    }
    let effective_net = if tls == TlsPolicy::AllowHttpLoopback {
        NetworkPolicy::AllowPrivate
    } else {
        net
    };
    if let Some(ip) = host_ip
        && effective_net == NetworkPolicy::PublicOnly
        && is_private_or_special_ip(ip)
    {
        bail!(
            "refusing to contact private/loopback/special-purpose IP {ip} in {url:?}; \
                 pass --allow-private-network to override (e.g. for an internal CA)"
        );
    }
    Ok(())
}

/// Validate an ACME directory URL against RFC 8555 §6.1 ("Use of HTTPS is
/// REQUIRED").
///
/// Thin wrapper over `validate_acme_url` that also emits the
/// loopback-testing warning when `http://` is permitted via `--insecure`.
///
/// # Errors
///
/// Fails with the same conditions as `validate_acme_url`.
pub(crate) fn validate_directory_url(url: &str, tls: TlsPolicy, net: NetworkPolicy) -> Result<()> {
    validate_acme_url(url, tls, net).with_context(|| format!("invalid directory URL {url:?}"))?;
    if reqwest::Url::parse(url).is_ok_and(|parsed| parsed.scheme() == "http") {
        warn!("Using plain http:// for ACME directory (loopback only) \u{2014} TESTING USE ONLY");
    }
    Ok(())
}

/// Validate an issuer-domain-name as it will appear in a dns-persist-01 TXT
/// record (draft-ietf-acme-dns-persist §3.1, basis RFC 8659 §4.2).
///
/// Priority-1 (RFC contract): rules transcribed from the spec —
/// LDH labels only, no wildcard (`*`), no underscore (`_`),
/// no trailing dot, A-label (Punycode) form if non-ASCII source,
/// ASCII-lowercase, total length ≤ 253 octets, ≥ 1 label.
///
/// # Errors
///
/// Fails if `name` is empty, longer than 253 bytes, non-ASCII, ends with `.`,
/// or contains `*` or `_`; or if any dot-separated label is empty, longer
/// than 63 bytes, has a non-alphanumeric first or last byte, or contains a
/// byte outside `[A-Za-z0-9-]`.
pub(crate) fn validate_issuer_domain_name(name: &str) -> Result<String> {
    if name.is_empty() {
        bail!("issuer-domain-name is empty");
    }
    if name.len() > 253 {
        bail!(
            "issuer-domain-name exceeds 253 octets ({} bytes)",
            name.len()
        );
    }
    if !name.is_ascii() {
        bail!(
            "issuer-domain-name must be ASCII A-label form (Punycode); got non-ASCII in {name:?}"
        );
    }
    if name.ends_with('.') {
        bail!("issuer-domain-name must not have a trailing dot: {name:?}");
    }
    if name.contains('*') {
        bail!("issuer-domain-name must not contain wildcard '*': {name:?}");
    }
    if name.contains('_') {
        bail!("issuer-domain-name must not contain underscore '_': {name:?}");
    }
    let lower = name.to_ascii_lowercase();
    for label in lower.split('.') {
        if label.is_empty() {
            bail!("issuer-domain-name has empty label: {name:?}");
        }
        if label.len() > 63 {
            bail!("issuer-domain-name label exceeds 63 octets: {label:?}");
        }
        let bytes = label.as_bytes();
        let first = bytes.first().copied().unwrap_or(b'-');
        let last = bytes.last().copied().unwrap_or(b'-');
        if !first.is_ascii_alphanumeric() || !last.is_ascii_alphanumeric() {
            bail!("issuer-domain-name label must start/end alphanumeric (LDH): {label:?}");
        }
        for &byte in bytes {
            if !(byte.is_ascii_alphanumeric() || byte == b'-') {
                bail!("issuer-domain-name label has non-LDH char {byte:?}: {label:?}");
            }
        }
    }
    Ok(lower)
}

/// Validate an `accounturi` value for a dns-persist-01 TXT record.
///
/// Priority-1 (RFC contract): RFC 8657 §3 requires "a URI"; RFC 8659 §4.2
/// value grammar forbids literal `;` (TXT structural separator), control
/// chars, space, DEL. RFC 9110 §4.2.4 forbids userinfo. Fragments are
/// stripped from a URI's identity, so we reject them too.
///
/// # Errors
///
/// Fails if `uri` is empty, longer than `MAX_ACME_URL_LEN` bytes, non-ASCII,
/// contains `;`, or contains a byte below `0x21` or equal to `0x7f`; or if
/// `reqwest::Url::parse` rejects it, or it contains userinfo or a fragment.
pub(crate) fn validate_account_uri(uri: &str) -> Result<String> {
    if uri.is_empty() {
        bail!("accounturi is empty");
    }
    if uri.len() > MAX_ACME_URL_LEN {
        bail!(
            "accounturi exceeds {MAX_ACME_URL_LEN} octets ({} bytes)",
            uri.len()
        );
    }
    if !uri.is_ascii() {
        bail!("accounturi must be ASCII (percent-encode non-ASCII): {uri:?}");
    }
    if uri.contains(';') {
        bail!("accounturi must not contain literal ';' (CAA value separator): {uri:?}");
    }
    for &byte in uri.as_bytes() {
        if byte < 0x21 || byte == 0x7f {
            bail!("accounturi contains control char or space: byte 0x{byte:02x}");
        }
    }
    let parsed =
        reqwest::Url::parse(uri).with_context(|| format!("accounturi not a URI: {uri:?}"))?;
    if !parsed.username().is_empty() || parsed.password().is_some() {
        bail!("accounturi must not contain userinfo: {uri:?}");
    }
    if parsed.fragment().is_some() {
        bail!("accounturi must not contain a fragment: {uri:?}");
    }
    Ok(uri.to_owned())
}

/// Validate a CAA-style parameter value per RFC 8659 §4.2:
///
/// Priority-1 (RFC contract): `value = *(%x21-3A / %x3C-7E)` —
/// printable ASCII excluding space (`%x20`), semicolon (`%x3B`), and DEL (`%x7F`).
///
/// # Errors
///
/// Fails if `value` is empty or contains a byte that is neither in
/// `0x21..=0x3A` nor in `0x3C..=0x7E`.
pub(crate) fn validate_caa_parameter_value(value: &str) -> Result<&str> {
    if value.is_empty() {
        bail!("CAA parameter value is empty");
    }
    for &byte in value.as_bytes() {
        let ok = (0x21..=0x3A).contains(&byte) || (0x3C..=0x7E).contains(&byte);
        if !ok {
            bail!(
                "CAA parameter value has byte 0x{byte:02x} outside RFC 8659 §4.2 grammar: {value:?}"
            );
        }
    }
    Ok(value)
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
    fn rejects_non_http_schemes() {
        for url in [
            "file:///etc/passwd",
            "data:text/plain,x",
            "gopher://x",
            "ftp://x/",
        ] {
            assert!(
                validate_acme_url(
                    url,
                    TlsPolicy::AllowHttpLoopback,
                    NetworkPolicy::AllowPrivate
                )
                .is_err(),
                "{url} should be rejected"
            );
        }
    }

    #[test]
    fn https_public_host_ok() {
        assert!(
            validate_acme_url(
                "https://acme-v02.api.letsencrypt.org/directory",
                TlsPolicy::RequireHttps,
                NetworkPolicy::PublicOnly
            )
            .is_ok(),
            "must succeed"
        );
    }

    #[test]
    fn http_rejected_without_insecure() {
        assert!(
            validate_acme_url(
                "http://localhost:14000/dir",
                TlsPolicy::RequireHttps,
                NetworkPolicy::PublicOnly
            )
            .is_err()
        );
    }

    #[test]
    fn http_loopback_ok_with_insecure() {
        for url in [
            "http://localhost/dir",
            "http://127.0.0.1:14000/dir",
            "http://[::1]/dir",
        ] {
            assert!(
                validate_acme_url(url, TlsPolicy::AllowHttpLoopback, NetworkPolicy::PublicOnly)
                    .is_ok(),
                "{url} should pass"
            );
        }
    }

    #[test]
    fn http_non_loopback_rejected_even_with_insecure() {
        assert!(
            validate_acme_url(
                "http://10.0.0.5/dir",
                TlsPolicy::AllowHttpLoopback,
                NetworkPolicy::AllowPrivate
            )
            .is_err()
        );
    }

    #[test]
    fn private_ipv4_literal_rejected_by_default() {
        for url in [
            "https://10.0.0.5/dir",
            "https://192.168.1.1/dir",
            "https://172.16.0.1/dir",
            "https://169.254.169.254/latest/meta-data/",
            "https://100.64.0.1/dir",
        ] {
            assert!(
                validate_acme_url(url, TlsPolicy::RequireHttps, NetworkPolicy::PublicOnly).is_err(),
                "{url} should be rejected"
            );
        }
    }

    #[test]
    fn private_ipv4_literal_allowed_with_opt_in() {
        assert!(
            validate_acme_url(
                "https://10.0.0.5/dir",
                TlsPolicy::RequireHttps,
                NetworkPolicy::AllowPrivate
            )
            .is_ok(),
            "must succeed"
        );
    }

    #[test]
    fn private_ipv6_literal_rejected() {
        for url in [
            "https://[::1]/dir",
            "https://[fc00::1]/dir",
            "https://[fe80::1]/dir",
        ] {
            assert!(
                validate_acme_url(url, TlsPolicy::RequireHttps, NetworkPolicy::PublicOnly).is_err(),
                "{url} should be rejected"
            );
        }
    }

    #[test]
    fn ipv4_mapped_ipv6_blocked_as_ipv4() {
        assert!(
            validate_acme_url(
                "https://[::ffff:10.0.0.5]/dir",
                TlsPolicy::RequireHttps,
                NetworkPolicy::PublicOnly
            )
            .is_err()
        );
        assert!(
            validate_acme_url(
                "https://[::ffff:10.0.0.5]/dir",
                TlsPolicy::RequireHttps,
                NetworkPolicy::AllowPrivate
            )
            .is_ok(),
            "must succeed"
        );
    }

    #[test]
    fn zone_id_urls_are_rejected_at_parse() {
        for url in ["https://[fe80::1%25eth0]/dir", "https://[fe80::1%eth0]/dir"] {
            assert!(
                validate_acme_url(url, TlsPolicy::RequireHttps, NetworkPolicy::PublicOnly).is_err(),
                "{url} should be rejected at Url::parse"
            );
        }
    }

    #[test]
    fn validate_acme_url_rejects_userinfo() {
        for url in [
            "https://attacker@trusted-ca.example/dir",
            "https://user:pass@trusted-ca.example/dir",
            "https://:pw@trusted-ca.example/dir",
        ] {
            assert!(
                validate_acme_url(url, TlsPolicy::RequireHttps, NetworkPolicy::PublicOnly).is_err(),
                "{url} should be rejected"
            );
        }
    }

    #[test]
    fn validate_acme_url_enforces_8000_octet_cap() {
        let host = "https://ca.example/";
        let pad_len = MAX_ACME_URL_LEN - host.len();
        let just_ok = format!("{host}{}", "a".repeat(pad_len));
        assert_eq!(just_ok.len(), MAX_ACME_URL_LEN);
        assert!(
            validate_acme_url(&just_ok, TlsPolicy::RequireHttps, NetworkPolicy::PublicOnly).is_ok(),
            "must succeed"
        );
        let too_long = format!("{host}{}", "a".repeat(pad_len + 1));
        assert!(
            validate_acme_url(
                &too_long,
                TlsPolicy::RequireHttps,
                NetworkPolicy::PublicOnly
            )
            .is_err()
        );
    }

    #[test]
    fn validate_issuer_domain_name_accepts_canonical() {
        for domain in ["example.com", "letsencrypt.org", "sub.example.co.uk"] {
            assert!(validate_issuer_domain_name(domain).is_ok(), "{domain}");
        }
    }

    #[test]
    fn validate_issuer_domain_name_lowercases() -> Result<()> {
        let out = validate_issuer_domain_name("Example.COM")?;
        assert_eq!(out, "example.com");
        Ok(())
    }

    #[test]
    fn validate_issuer_domain_name_rejects_injection_attempts() {
        for domain in [
            "evil.com; rogue=x",
            "evil.com;rogue",
            "evil.com\n",
            "evil.com ",
            "*.example.com",
            "_acme.example.com",
            "example.com.",
            "",
            "caf\u{e9}.example",
        ] {
            assert!(
                validate_issuer_domain_name(domain).is_err(),
                "{domain:?} must be rejected"
            );
        }
    }

    #[test]
    fn validate_issuer_domain_name_enforces_length() {
        let too_long = format!("{}.example", "a".repeat(250));
        assert!(validate_issuer_domain_name(&too_long).is_err(), "must fail");
        let too_long_label = format!("{}.example", "a".repeat(64));
        assert!(
            validate_issuer_domain_name(&too_long_label).is_err(),
            "must fail"
        );
    }

    #[test]
    fn validate_account_uri_accepts_https_and_http() {
        assert!(
            validate_account_uri("https://acme.example/acct/123").is_ok(),
            "must succeed"
        );
        assert!(
            validate_account_uri("http://acme.example/acct/123").is_ok(),
            "must succeed"
        );
    }

    #[test]
    fn validate_account_uri_rejects_injection_attempts() {
        for uri in [
            "https://acme.example/acct;rogue=x",
            "https://acme.example/acct/1\n",
            "https://acme.example/acct/1 ",
            "https://user:pw@acme.example/acct/1",
            "https://attacker@acme.example/acct/1",
            "https://acme.example/acct/1#frag",
            "not-a-url",
            "",
            "https://acm\u{e9}.example/acct/1",
        ] {
            assert!(
                validate_account_uri(uri).is_err(),
                "{uri:?} must be rejected"
            );
        }
    }

    #[test]
    fn validate_account_uri_accepts_percent_encoded_semicolon() {
        // DNS TXT parsers split on literal `;`, not on `%3B`.
        assert!(
            validate_account_uri("https://acme.example/acct/1%3Bx").is_ok(),
            "must succeed"
        );
    }

    #[test]
    fn validate_caa_parameter_value_accepts_canonical() {
        for value in ["wildcard", "non-wildcard", "foo-bar", "v=1"] {
            assert!(validate_caa_parameter_value(value).is_ok(), "{value}");
        }
    }

    #[test]
    fn validate_caa_parameter_value_rejects_injection_attempts() {
        for value in [
            "wildcard; rogue=x",
            "wild card",
            "wild\nard",
            "wild\x7fard",
            "wildcard\u{e9}",
            "",
        ] {
            assert!(
                validate_caa_parameter_value(value).is_err(),
                "{value:?} must be rejected"
            );
        }
    }
}
