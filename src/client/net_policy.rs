//! Network reachability policy + IP classification used by the SSRF defenses.
//!
//! Two policy enums (`TlsPolicy`, `NetworkPolicy`) and the IP classifier
//! (`is_private_or_special_ip`) live here so URL validation and the
//! connect-time DNS resolver can share them without circular imports.

use core::net::{IpAddr, Ipv4Addr, Ipv6Addr};

/// Classifies an IP as "must not be reached by an ACME client" unless the
/// operator explicitly opted in.
///
/// Covers loopback, RFC1918 private, link-local (incl. cloud metadata at
/// 169.254.169.254), unspecified, multicast, broadcast, documentation,
/// CGNAT, IETF protocol assignments, benchmarking, and reserved IPv4
/// ranges; IPv6 loopback, unspecified, ULA, link-local, multicast, and
/// documentation; IPv4-mapped IPv6 (a common SSRF bypass); and NAT64
/// well-known-prefix (`64:ff9b::/96`) or IPv4-compatible (`::/96`) IPv6
/// addresses whose embedded IPv4 is itself private or special.
pub(crate) const fn is_private_or_special_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => is_private_or_special_ipv4(v4),
        IpAddr::V6(v6) => {
            if let Some(mapped) = v6.to_ipv4_mapped() {
                return is_private_or_special_ipv4(mapped);
            }
            is_private_or_special_ipv6(v6)
        }
    }
}

/// Classifies an IPv4 address as private or special-purpose.
///
/// Matches loopback, RFC1918 private, link-local, multicast, broadcast,
/// unspecified, documentation, CGNAT (RFC 6598, `100.64.0.0/10`), IETF
/// protocol assignments (RFC 6890, `192.0.0.0/24`), benchmarking (RFC 2544,
/// `198.18.0.0/15`), and reserved (RFC 1112, `240.0.0.0/4`) ranges.
const fn is_private_or_special_ipv4(ip: Ipv4Addr) -> bool {
    if ip.is_loopback()
        || ip.is_private()
        || ip.is_link_local()
        || ip.is_multicast()
        || ip.is_broadcast()
        || ip.is_unspecified()
        || ip.is_documentation()
    {
        return true;
    }
    let octets = ip.octets();
    // CGNAT (RFC 6598): 100.64.0.0/10
    if octets[0] == 100 && (octets[1] & 0xC0) == 64 {
        return true;
    }
    // IETF protocol assignments (RFC 6890): 192.0.0.0/24
    if octets[0] == 192 && octets[1] == 0 && octets[2] == 0 {
        return true;
    }
    // Benchmarking (RFC 2544): 198.18.0.0/15
    if octets[0] == 198 && (octets[1] == 18 || octets[1] == 19) {
        return true;
    }
    // Reserved for future use (RFC 1112): 240.0.0.0/4
    if octets[0] >= 240 {
        return true;
    }
    false
}

/// Classifies an IPv6 address as private or special-purpose.
///
/// Matches loopback, unspecified, multicast, unique local addresses (RFC 4193,
/// `fc00::/7`), link-local (`fe80::/10`), documentation (RFC 3849,
/// `2001:db8::/32`), and NAT64 well-known-prefix (RFC 6052, `64:ff9b::/96`)
/// or deprecated IPv4-compatible (RFC 4291 §2.5.5.1, `::/96`) addresses when
/// their embedded IPv4 is private or special.
///
/// IPv4-mapped addresses (`::ffff:0:0/96`) are not matched here;
/// `is_private_or_special_ip` unwraps them before calling this function.
const fn is_private_or_special_ipv6(ip: Ipv6Addr) -> bool {
    if ip.is_loopback() || ip.is_unspecified() || ip.is_multicast() {
        return true;
    }
    let groups = ip.segments();
    // Unique local addresses (RFC 4193): fc00::/7
    if (groups[0] & 0xfe00) == 0xfc00 {
        return true;
    }
    // Link-local: fe80::/10
    if (groups[0] & 0xffc0) == 0xfe80 {
        return true;
    }
    // Documentation (RFC 3849): 2001:db8::/32
    if groups[0] == 0x2001 && groups[1] == 0x0db8 {
        return true;
    }
    // NAT64 well-known prefix (RFC 6052) 64:ff9b::/96 and deprecated
    // IPv4-compatible IPv6 (RFC 4291 §2.5.5.1) ::/96 both embed an IPv4 in the
    // low 32 bits. On a host with such routing, [64:ff9b::7f00:1] / [::7f00:1]
    // actually reach the embedded IPv4 (e.g. 127.0.0.1), so classify it to
    // close that SSRF bypass. (`::`/`::1` are already handled above.)
    if (groups[0] == 0x0064
        && groups[1] == 0xff9b
        && groups[2] == 0
        && groups[3] == 0
        && groups[4] == 0
        && groups[5] == 0)
        || (groups[0] == 0
            && groups[1] == 0
            && groups[2] == 0
            && groups[3] == 0
            && groups[4] == 0
            && groups[5] == 0)
    {
        return is_private_or_special_ipv4(embedded_ipv4(groups));
    }
    false
}

/// The IPv4 address in the last two groups of an IPv6 address.
const fn embedded_ipv4(segments: [u16; 8]) -> Ipv4Addr {
    let [_, _, _, _, _, _, high, low] = segments;
    let [first, second] = high.to_be_bytes();
    let [third, fourth] = low.to_be_bytes();
    Ipv4Addr::new(first, second, third, fourth)
}

/// TLS policy for ACME URL validation. Distinct enum (not `bool`) so it cannot
/// be positionally swapped with `NetworkPolicy` at call sites.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum TlsPolicy {
    /// `https://` only (RFC 8555 §6.1 default).
    RequireHttps,
    /// Permits `http://` for loopback hosts only and disables TLS certificate
    /// verification — `--insecure`.
    AllowHttpLoopback,
}

/// Network reachability policy for ACME URL validation. Distinct enum so it
/// cannot be positionally swapped with `TlsPolicy`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum NetworkPolicy {
    /// Rejects IPs for which `is_private_or_special_ip` is true (private,
    /// loopback, link-local, special-purpose), both as URL literals and as
    /// DNS-resolved addresses.
    PublicOnly,
    /// Permits private/special IPs — `--allow-private-network`.
    ///
    /// Also implied by `TlsPolicy::AllowHttpLoopback`: `policies_from_cli_flags`
    /// selects it when `insecure` is set, and `validate_acme_url` grants it
    /// whenever `tls` is `AllowHttpLoopback`.
    AllowPrivate,
}

impl TlsPolicy {
    /// Maps the `--insecure` flag to a `TlsPolicy`.
    ///
    /// Returns `AllowHttpLoopback` when `insecure` is `true`, otherwise
    /// `RequireHttps`.
    pub(crate) const fn from_insecure(insecure: bool) -> Self {
        if insecure {
            Self::AllowHttpLoopback
        } else {
            Self::RequireHttps
        }
    }

    /// Reports whether this policy disables TLS certificate verification.
    ///
    /// `AllowHttpLoopback` (from `--insecure`) returns `true`, so HTTPS
    /// requests under that policy also accept invalid certificates.
    pub(crate) const fn accepts_invalid_certs(self) -> bool {
        matches!(self, Self::AllowHttpLoopback)
    }
}

impl NetworkPolicy {
    /// Maps the `--allow-private-network` flag to a `NetworkPolicy`.
    ///
    /// Returns `AllowPrivate` when `allow_private` is `true`, otherwise
    /// `PublicOnly`.
    pub(crate) const fn from_allow_private(allow_private: bool) -> Self {
        if allow_private {
            Self::AllowPrivate
        } else {
            Self::PublicOnly
        }
    }

    /// Reports whether this policy permits private or special-purpose addresses.
    ///
    /// Returns `true` only for `AllowPrivate`; `PublicOnly` returns `false`.
    pub(crate) const fn allows_private(self) -> bool {
        matches!(self, Self::AllowPrivate)
    }
}

/// CLI network-safety flags, named to make call sites swap-proof.
#[derive(Clone, Copy, Debug)]
pub(crate) struct NetFlags {
    /// Whether `insecure` is enabled (`--insecure`, `ACME_INSECURE`, or config
    /// `insecure = true`): permits `http://` on loopback and disables TLS
    /// certificate verification.
    pub insecure: bool,
    /// Whether `allow_private_network` is enabled (`--allow-private-network`,
    /// `ACME_ALLOW_PRIVATE_NETWORK`, or config): permits private and
    /// special-purpose addresses.
    pub allow_private_network: bool,
}

/// Builds the `(tls, network)` policy pair from the CLI flags in one call.
///
/// This is the canonical conversion used by every handler that contacts the
/// ACME server and keeps the bool-to-enum mapping in one place. `--insecure`
/// implies `NetworkPolicy::AllowPrivate` because the connect-time
/// `SsrfSafeResolver` only sees `NetworkPolicy` and must also allow loopback,
/// private, and other special-purpose hosts.
pub(crate) const fn policies_from_cli_flags(flags: NetFlags) -> (TlsPolicy, NetworkPolicy) {
    let tls = TlsPolicy::from_insecure(flags.insecure);
    // --insecure implies private/loopback access: validate_acme_url and the
    // CLI docs both promise this, but the connect-time SsrfSafeResolver only
    // sees NetworkPolicy, so we must fold the implication in here.
    let net = NetworkPolicy::from_allow_private(flags.allow_private_network || flags.insecure);
    (tls, net)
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
    fn classifies_private_ips() -> anyhow::Result<()> {
        assert!(is_private_or_special_ip(IpAddr::V4(Ipv4Addr::LOCALHOST)));
        assert!(is_private_or_special_ip(IpAddr::V4(Ipv4Addr::new(
            169, 254, 169, 254
        ))));
        assert!(is_private_or_special_ip(IpAddr::V4(Ipv4Addr::new(
            100, 64, 0, 1
        ))));
        assert!(!is_private_or_special_ip(IpAddr::V4(Ipv4Addr::new(
            8, 8, 8, 8
        ))));
        assert!(!is_private_or_special_ip(IpAddr::V4(Ipv4Addr::new(
            104, 16, 0, 1
        ))));
        assert!(is_private_or_special_ip(IpAddr::V6(Ipv6Addr::LOCALHOST)));
        assert!(is_private_or_special_ip("fc00::1".parse()?));
        assert!(is_private_or_special_ip("fe80::1".parse()?));
        Ok(())
    }

    #[test]
    fn l1_nat64_and_v4compat_blocked() -> anyhow::Result<()> {
        // NAT64 64:ff9b::/96 embedding loopback / private must be blocked,
        // embedding a public IPv4 must NOT be (NAT64 to public is legitimate).
        assert!(is_private_or_special_ip("64:ff9b::7f00:1".parse()?)); // 127.0.0.1
        assert!(is_private_or_special_ip("64:ff9b::a00:1".parse()?)); // 10.0.0.1
        assert!(is_private_or_special_ip("64:ff9b::a9fe:a9fe".parse()?)); // 169.254.169.254
        assert!(!is_private_or_special_ip("64:ff9b::808:808".parse()?)); // 8.8.8.8
        // Deprecated IPv4-compatible ::/96 embedding loopback / private blocked.
        assert!(is_private_or_special_ip("::7f00:1".parse()?)); // ::127.0.0.1
        assert!(is_private_or_special_ip("::a00:1".parse()?)); // ::10.0.0.1
        assert!(!is_private_or_special_ip("::808:808".parse()?)); // ::8.8.8.8
        Ok(())
    }

    #[test]
    fn net_flags_insecure_forces_allow_private_even_when_flag_off() {
        // The implication --insecure ⇒ allow private is contractual (see the
        // comment in policies_from_cli_flags). Lock it with a round-trip test
        // so a future refactor cannot silently break the SSRF-on-loopback path
        // that --insecure callers depend on.
        let (tls, net) = policies_from_cli_flags(NetFlags {
            insecure: true,
            allow_private_network: false,
        });
        assert_eq!(tls, TlsPolicy::AllowHttpLoopback);
        assert_eq!(net, NetworkPolicy::AllowPrivate);

        let (default_tls, default_net) = policies_from_cli_flags(NetFlags {
            insecure: false,
            allow_private_network: false,
        });
        assert_eq!(default_tls, TlsPolicy::RequireHttps);
        assert_eq!(default_net, NetworkPolicy::PublicOnly);

        let (opt_in_tls, opt_in_net) = policies_from_cli_flags(NetFlags {
            insecure: false,
            allow_private_network: true,
        });
        assert_eq!(opt_in_tls, TlsPolicy::RequireHttps);
        assert_eq!(opt_in_net, NetworkPolicy::AllowPrivate);
    }
}
