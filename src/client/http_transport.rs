//! HTTP transport: SSRF-safe DNS resolver, shared client builder, and the
//! parsed ACME response wrapper used by every signed request.

use alloc::sync::Arc;
use anyhow::{Context as _, Result, bail};
use core::error;
use core::net::SocketAddr;
use core::time::Duration;
use reqwest::dns::Addrs;
use reqwest::dns::Name;
use reqwest::dns::Resolve;
use reqwest::dns::Resolving;
use reqwest::header::HeaderMap;
use reqwest::redirect::Policy;
use reqwest::tls::Version;
#[cfg(feature = "tls-aws-lc")]
use rustls::crypto::aws_lc_rs;
#[cfg(not(feature = "tls-aws-lc"))]
use rustls::crypto::ring;
use serde::de::DeserializeOwned;
use tokio::net;

use crate::sanitize::untrusted_block;
use crate::types::AcmeError;

use super::net_policy::is_private_or_special_ip;

/// `User-Agent` header value sent on every request: `acme-client-rs/<crate version>`.
const USER_AGENT_VALUE: &str = concat!("acme-client-rs/", env!("CARGO_PKG_VERSION"));

/// reqwest DNS resolver that rejects hostnames resolving to private,
/// loopback, link-local, multicast or other special-purpose addresses.
///
/// This is the connect-time half of SSRF defense and closes the
/// DNS-rebinding race that a synchronous pre-check cannot.
pub(super) struct SsrfSafeResolver {
    /// Policy deciding whether private and special-purpose resolved addresses are allowed.
    network: super::net_policy::NetworkPolicy,
}

impl SsrfSafeResolver {
    /// Creates a resolver enforcing `network` and returns it in an `Arc` for reqwest to share.
    pub(super) fn new(network: super::net_policy::NetworkPolicy) -> Arc<Self> {
        Arc::new(Self { network })
    }
}

impl Resolve for SsrfSafeResolver {
    fn resolve(&self, name: Name) -> Resolving {
        let allow_private = self.network.allows_private();
        Box::pin(async move {
            let host = name.as_str().to_owned();
            let resolved = net::lookup_host((host.as_str(), 0)).await?;
            let filtered: Vec<SocketAddr> = if allow_private {
                resolved.collect()
            } else {
                resolved
                    .filter(|sa| !is_private_or_special_ip(sa.ip()))
                    .collect()
            };
            if filtered.is_empty() {
                let err: Box<dyn error::Error + Send + Sync> = format!(
                    "host {host:?} resolved only to private/loopback/special-purpose addresses; \
                     pass --allow-private-network to override"
                )
                .into();
                return Err(err);
            }
            let iter: Addrs = Box::new(filtered.into_iter());
            Ok(iter)
        })
    }
}

#[cfg(not(any(feature = "tls-aws-lc", feature = "tls-ring")))]
compile_error!("enable one TLS provider feature: `tls-aws-lc` (default) or `tls-ring`");

/// Make the compiled-in TLS provider the process default. Without one, reqwest
/// panics when a client is built.
fn install_tls_provider() {
    #[cfg(feature = "tls-aws-lc")]
    let provider = aws_lc_rs::default_provider();
    #[cfg(all(feature = "tls-ring", not(feature = "tls-aws-lc")))]
    #[expect(deprecated, reason = "ring is the only provider that builds for MIPS")]
    let provider = ring::default_provider();
    // An error means that a provider is already installed.
    let _unused = provider.install_default();
}

/// Build a `reqwest::Client` with the project's standard headers, timeouts,
/// redirect policy and TLS settings.
///
/// Centralizing this prevents drift
/// between `AcmeClient::new` and ad-hoc HTTP calls (e.g. `list-profiles`).
///
/// `connect_timeout_secs` caps TCP + TLS handshake. The whole-request
/// timeout is fixed at 120s. Auto-redirects are disabled because RFC 8555
/// drives its own resource navigation via `Location` headers on
/// non-redirect responses (newAccount, newOrder); transparent 30x
/// following would corrupt nonce handling and hide CA misconfiguration.
///
/// # Errors
///
/// Fails if `reqwest::Client::builder().build()` cannot initialize the TLS
/// backend or rejects the configuration.
pub(crate) fn build_http_client(
    tls: super::net_policy::TlsPolicy,
    connect_timeout_secs: u64,
    network: super::net_policy::NetworkPolicy,
) -> Result<reqwest::Client> {
    install_tls_provider();
    reqwest::Client::builder()
        .user_agent(USER_AGENT_VALUE)
        .connect_timeout(Duration::from_secs(connect_timeout_secs))
        .timeout(Duration::from_mins(2))
        .redirect(Policy::none())
        // README security posture promises a TLS 1.2 minimum; make the floor
        // explicit instead of relying on the backend default.
        .min_tls_version(Version::TLS_1_2)
        .danger_accept_invalid_certs(tls.accepts_invalid_certs())
        .dns_resolver(SsrfSafeResolver::new(network))
        .build()
        .context("failed to build HTTP client")
}

/// Parsed ACME response (status + headers + body bytes).
pub(crate) struct AcmeResponse {
    /// HTTP status code returned by the ACME server.
    pub status: reqwest::StatusCode,
    /// Response headers, including `Location` on resource-creation responses.
    pub headers: HeaderMap,
    /// Response body bytes as received, not parsed as JSON or text.
    pub body: Vec<u8>,
}

impl AcmeResponse {
    /// Deserializes the response body as JSON into `T`.
    ///
    /// # Errors
    ///
    /// Fails if the body is not valid JSON or does not deserialize into `T`;
    /// the error includes a sanitized rendering of the body.
    pub(crate) fn json<T>(&self) -> Result<T>
    where
        T: DeserializeOwned,
    {
        serde_json::from_slice(&self.body).with_context(|| {
            format!(
                "failed to parse response body: {}",
                untrusted_block(&self.body)
            )
        })
    }

    /// Extracts and parses the `Location` response header as a URL.
    ///
    /// # Errors
    ///
    /// Fails if the header is absent, its value is not valid visible ASCII,
    /// or it does not parse as a URL.
    pub(crate) fn location(&self) -> Result<url::Url> {
        let raw = self
            .headers
            .get("location")
            .context("no Location header in response")?
            .to_str()
            .context("invalid Location header value")?;
        raw.parse()
            .with_context(|| format!("Location header is not a valid URL: {raw}"))
    }

    /// Like [`location`](Self::location) but rejects the URL if it points at a
    /// private/loopback/special-purpose address or otherwise violates policy.
    /// A malicious or compromised CA can redirect follow-up navigation
    /// (account/order/authz URLs) at internal services via the `Location`
    /// header; this closes that SSRF vector at the boundary where the URL
    /// first enters the client.
    ///
    /// # Errors
    ///
    /// Fails if [`location`](Self::location) fails, or if
    /// `validate_acme_url` rejects the URL: over 8000 octets, scheme other
    /// than `http`/`https`, userinfo present, `http` when `tls` is
    /// `RequireHttps` or the host is not loopback, or a private/special-purpose
    /// IP literal when the effective network policy is `PublicOnly`
    /// (`AllowHttpLoopback` implies `AllowPrivate`).
    pub(crate) fn validated_location(
        &self,
        tls: super::net_policy::TlsPolicy,
        network: super::net_policy::NetworkPolicy,
    ) -> Result<url::Url> {
        let url = self.location()?;
        super::url_validation::validate_acme_url(url.as_str(), tls, network)
            .context("Location header URL failed validation")?;
        Ok(url)
    }

    /// Checks the status, converting a 4xx or 5xx response into an error.
    ///
    /// # Errors
    ///
    /// Fails if `status` is a client (4xx) or server (5xx) error. The message
    /// uses a parsed [`AcmeError`] when the body deserializes as one, otherwise
    /// a sanitized body excerpt. Other statuses, including 3xx, succeed.
    pub(crate) fn ensure_success(&self) -> Result<()> {
        if self.status.is_client_error() || self.status.is_server_error() {
            if let Ok(err) = serde_json::from_slice::<AcmeError>(&self.body) {
                bail!("ACME error (HTTP {}): {err}", self.status);
            }
            bail!(
                "HTTP error {}: {}",
                self.status,
                untrusted_block(&self.body)
            );
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    #![expect(
        clippy::missing_panics_doc,
        reason = "a test fails by panicking and has no published docs"
    )]
    #![expect(clippy::expect_used, reason = "a test fails by panicking")]
    use super::*;
    use reqwest::header::HeaderValue;

    fn response_with_location(loc: &str) -> AcmeResponse {
        let mut headers = HeaderMap::new();
        drop(headers.insert(
            "location",
            HeaderValue::from_str(loc).expect("valid header"),
        ));
        AcmeResponse {
            status: reqwest::StatusCode::CREATED,
            headers,
            body: Vec::new(),
        }
    }

    // M1: a Location pointing at a private/loopback address must be rejected
    // under the production policy, but accepted for a public host.
    #[test]
    fn m1_validated_location_rejects_private_targets() {
        let (tls, net) =
            super::super::net_policy::policies_from_cli_flags(super::super::net_policy::NetFlags {
                insecure: false,
                allow_private_network: false,
            });

        assert!(
            response_with_location("https://acme.example.com/acct/1")
                .validated_location(tls, net)
                .is_ok(),
            "must succeed"
        );

        assert!(
            response_with_location("https://127.0.0.1/acct/1")
                .validated_location(tls, net)
                .is_err(),
            "must fail"
        );
        assert!(
            response_with_location("https://[::1]/acct/1")
                .validated_location(tls, net)
                .is_err(),
            "must fail"
        );
        assert!(
            response_with_location("file:///etc/passwd")
                .validated_location(tls, net)
                .is_err(),
            "must fail"
        );
    }

    #[test]
    fn m1_validated_location_allows_private_with_override() {
        let (tls, net) =
            super::super::net_policy::policies_from_cli_flags(super::super::net_policy::NetFlags {
                insecure: true,
                allow_private_network: true,
            });
        assert!(
            response_with_location("https://127.0.0.1/acct/1")
                .validated_location(tls, net)
                .is_ok(),
            "must succeed"
        );
    }
}
