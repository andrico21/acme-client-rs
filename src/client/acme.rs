//! `AcmeClient` — RFC 8555 protocol driver.
//!
//! Every mutating request is a signed JWS POST. Nonces are cached from the
//! `Replay-Nonce` response header (RFC 8555 §6.5) and a single automatic
//! retry is performed on `badNonce` using the fresh nonce returned by the
//! rejecting response.
//!
//! The client is decomposed into two sub-structs:
//! - [`Directory`]: immutable after construction; holds the parsed ACME
//!   directory document (RFC 8555 §7.1.1). Public methods borrow URLs from
//!   here via `&self.directory.X` without ever cloning.
//! - [`Transport`]: mutable; holds the HTTP client, nonce cache, account
//!   URL, and the account signing key. Mutating methods take
//!   `&mut self.transport`.
//!
//! Because the two live in disjoint sub-fields, calls like
//! `self.transport.signed_request(&self.directory.new_order, …)` borrow
//! both halves at once without conflict. This is the "Struct Decomposition
//! for Independent Borrowing" pattern (`RUST_GUIDELINES` §6) and is what
//! lets the URL fields be typed as `url::Url` end-to-end instead of `String`.

use crate::sanitize;
use anyhow::{Context as _, Result, bail};
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use core::time::Duration;
use reqwest::header;
use reqwest::header::CONTENT_TYPE;
use reqwest::header::HeaderMap;
use std::collections::HashMap;
use tracing::{debug, info, warn};
use url::Url;

use crate::jws::AccountKey;
use crate::types::{
    Account, AcmeError, AcmeErrorType, Authorization, Challenge, DeactivateAccountRequest,
    Directory, FinalizeRequest, Identifier, NewAccountRequest, NewAuthorizationRequest,
    NewOrderRequest, Order, RenewalInfo, RevokeCertRequest, validate_server_identifier,
};

use super::http_transport::{AcmeResponse, build_http_client};
use super::net_policy::{NetFlags, NetworkPolicy, TlsPolicy, policies_from_cli_flags};
use super::url_validation::validate_acme_url;

/// Parse a `Retry-After` header (RFC 9110 §10.2.3) into a `Duration`.
///
/// Accepts both wire forms: delta-seconds, and the IMF-fixdate HTTP-date that
/// §5.6.7 also permits. A date already in the past yields `None` rather than
/// `Duration::ZERO`, so a server stuck on a stale date cannot drive a polling
/// loop into repeated zero-length sleeps.
fn parse_retry_after(headers: &HeaderMap) -> Option<Duration> {
    let raw = headers.get(header::RETRY_AFTER)?.to_str().ok()?.trim();
    if let Ok(secs) = raw.parse::<u64>() {
        return Some(Duration::from_secs(secs));
    }
    let fmt = time::macros::format_description!(
        "[weekday repr:short], [day] [month repr:short] [year] [hour]:[minute]:[second] GMT"
    );
    let when = time::PrimitiveDateTime::parse(raw, fmt).ok()?.assume_utc();
    let now = time::OffsetDateTime::now_utc().unix_timestamp();
    let secs = u64::try_from(when.unix_timestamp().saturating_sub(now)).ok()?;
    (secs > 0).then(|| Duration::from_secs(secs))
}

/// Media type of the signed JWS request body (RFC 8555 §6.2).
const JOSE_CONTENT_TYPE: &str = "application/jose+json";

/// ACME protocol client holding the immutable directory and mutable session transport.
pub(crate) struct AcmeClient {
    /// Immutable after construction (RFC 8555 §7.1.1).
    directory: Directory,
    /// Mutable: nonce cache, account URL, HTTP client, signing key.
    transport: Transport,
}

/// JWS signing-mode selector for `Transport::signed_request_inner`.
///
/// `Auto` picks KID when `account_url` is `Some`, JWK otherwise — the
/// default for every endpoint except `newAccount`. `ForceJwk` overrides
/// the cached `account_url` and signs with the inline JWK, as required
/// by RFC 8555 §6.2 for newAccount even when this client previously
/// learned an account URL (e.g. from a same-process ARI precheck).
#[derive(Clone, Copy)]
enum SigningMode {
    /// Use KID when `account_url` is set, otherwise the inline JWK.
    Auto,
    /// Always sign with the inline JWK, ignoring any cached `account_url`.
    ForceJwk,
}

/// Mutable per-session state extracted from `AcmeClient` so that public
/// methods can borrow `&self.directory.X` (URLs) and `&mut self.transport`
/// at the same call site without a borrow conflict.
struct Transport {
    /// HTTP client configured with the session's TLS and network policies.
    http: reqwest::Client,
    /// Account key used to sign outgoing JWS requests and build the public JWK.
    account_key: AccountKey,
    /// Cached single-use Replay-Nonce; `None` means the next signed request fetches one.
    nonce: Option<String>,
    /// Account URL used as the JWS `kid`; `None` until an account URL is known.
    account_url: Option<Url>,
    /// Whether `--insecure` was selected: disables TLS certificate verification
    /// and permits `http://` on loopback (testing only).
    insecure: bool,
    /// Whether private and special-purpose network addresses are allowed.
    allow_private: bool,
}

impl Transport {
    /// Derive the TLS and network policies from the stored client flags.
    const fn url_policies(&self) -> (TlsPolicy, NetworkPolicy) {
        policies_from_cli_flags(NetFlags {
            insecure: self.insecure,
            allow_private_network: self.allow_private,
        })
    }

    // ── Nonce management (RFC 8555 §7.2) ────────────────────────────────

    /// Fetch a fresh nonce from the directory's `newNonce` endpoint via HEAD.
    ///
    /// # Errors
    ///
    /// Fails if `new_nonce` fails URL validation, the HTTP request fails, or
    /// the response lacks a valid ASCII `Replay-Nonce` header.
    // NOT cancel-safe: HEAD newNonce consumes a server nonce; drop mid-flight
    // leaks a nonce slot until the CA's TTL expires.
    async fn fetch_nonce(&self, new_nonce: &Url) -> Result<String> {
        {
            let (tls, net) = self.url_policies();
            validate_acme_url(new_nonce.as_str(), tls, net)
        }
        .with_context(|| "newNonce URL failed validation".to_owned())?;
        debug!("Fetching fresh nonce via HEAD {new_nonce}");
        let resp = self
            .http
            .head(new_nonce.as_str())
            .send()
            .await
            .context("failed to fetch nonce")?;
        let nonce = resp
            .headers()
            .get("replay-nonce")
            .context("server did not return Replay-Nonce header")?
            .to_str()
            .context("Replay-Nonce is not valid ASCII")?
            .to_owned();
        // Log only the length: a Replay-Nonce is a single-use anti-replay
        // credential (RFC 8555 §6.5) and must not appear in logs.
        debug!(len = nonce.len(), "Obtained nonce");
        Ok(nonce)
    }

    /// Return the cached nonce, fetching a fresh one when the cache is empty.
    ///
    /// # Errors
    ///
    /// Fails only when the cache is empty and [`Self::fetch_nonce`] fails.
    // NOT cancel-safe: pops cached nonce or calls fetch_nonce; cancellation
    // mid-fetch leaks a nonce.
    async fn get_nonce(&mut self, new_nonce: &Url) -> Result<String> {
        match self.nonce.take() {
            Some(n) => Ok(n),
            None => self.fetch_nonce(new_nonce).await,
        }
    }

    /// Make sure that a request to `url` can be sent: check the URL, and get a
    /// nonce for it.
    ///
    /// # Errors
    ///
    /// Fails if `url` fails URL validation or nonce retrieval fails.
    // NOT cancel-safe: see `get_nonce`.
    async fn prepare(&mut self, url: &Url, new_nonce: &Url) -> Result<()> {
        let (tls, net) = self.url_policies();
        validate_acme_url(url.as_str(), tls, net)
            .with_context(|| format!("the CA sent a URL that is not allowed: {url}"))?;
        self.nonce = Some(self.get_nonce(new_nonce).await?);
        Ok(())
    }

    /// Cache the `Replay-Nonce` response header, if present and valid ASCII.
    fn save_nonce(&mut self, headers: &HeaderMap) {
        if let Some(val) = headers.get("replay-nonce")
            && let Ok(text) = val.to_str()
        {
            self.nonce = Some(text.to_owned());
        }
    }

    // ── Signed POST with badNonce retry (RFC 8555 §6.2, §6.5) ──────────

    /// Send a signed POST to `url`. `new_nonce` is the directory's newNonce
    /// endpoint, used only if the nonce cache is empty.
    ///
    /// Signing mode is auto-selected from `account_url`: KID if set,
    /// JWK otherwise. For newAccount, callers MUST use
    /// [`Self::signed_request_force_jwk`] instead — RFC 8555 §6.2 forbids `kid`
    /// on `newAccount` regardless of any cached account URL on the same
    /// client instance.
    ///
    /// # Errors
    ///
    /// Fails for the same reasons as [`Self::signed_request_inner`].
    // NOT cancel-safe: consumes a nonce and may mutate server state (account,
    // order, authz, challenge). Drop mid-POST leaves CA-side state partially
    // updated; retry with fresh nonce is the only recovery.
    async fn signed_request(
        &mut self,
        url: &Url,
        new_nonce: &Url,
        payload: &str,
    ) -> Result<AcmeResponse> {
        self.signed_request_inner(url, new_nonce, payload, SigningMode::Auto)
            .await
    }

    /// Send a signed POST to `url` with the **JWK** signing mode forced,
    /// regardless of whether `account_url` is already set on this client.
    ///
    /// RFC 8555 §6.2 mandates `jwk` (not `kid`) on `newAccount` requests.
    /// This entry point exists so a single client instance can be reused
    /// for multiple newAccount calls (e.g. after an ARI precheck stashed
    /// an account URL) without violating §6.2.
    ///
    /// # Errors
    ///
    /// Fails for the same reasons as [`Self::signed_request_inner`].
    // NOT cancel-safe: same as `signed_request`.
    async fn signed_request_force_jwk(
        &mut self,
        url: &Url,
        new_nonce: &Url,
        payload: &str,
    ) -> Result<AcmeResponse> {
        self.signed_request_inner(url, new_nonce, payload, SigningMode::ForceJwk)
            .await
    }

    /// Sign and POST `payload` to `url`, retrying once on `badNonce`.
    ///
    /// # Errors
    ///
    /// Fails if `url` fails URL validation, nonce retrieval or JWS signing
    /// fails, the HTTP request fails, or reading the response body fails.
    // NOT cancel-safe: see `signed_request`.
    async fn signed_request_inner(
        &mut self,
        url: &Url,
        new_nonce: &Url,
        payload: &str,
        mode: SigningMode,
    ) -> Result<AcmeResponse> {
        let url_str = url.as_str();
        {
            let (tls, net) = self.url_policies();
            validate_acme_url(url_str, tls, net)
        }
        .with_context(|| format!("signed_request target URL failed validation: {url_str}"))?;
        for attempt in 0_u8..2 {
            let nonce = self.get_nonce(new_nonce).await?;

            let body = match (mode, self.account_url.as_ref().map(Url::as_str)) {
                (SigningMode::ForceJwk, _) | (SigningMode::Auto, None) => self
                    .account_key
                    .sign_with_jwk(payload, &nonce, url_str)
                    .with_context(|| format!("failed to sign JWS POST to {url_str} with JWK"))?,
                (SigningMode::Auto, Some(kid)) => self
                    .account_key
                    .sign_with_kid(payload, &nonce, url_str, kid)
                    .with_context(|| format!("failed to sign JWS POST to {url_str} with KID"))?,
            };

            debug!(%url, attempt, "Sending signed POST");
            let resp = self
                .http
                .post(url_str)
                .header(CONTENT_TYPE, JOSE_CONTENT_TYPE)
                .body(body)
                .send()
                .await
                .context("signed POST request failed")?;

            let status = resp.status();
            let headers = resp.headers().clone();
            self.save_nonce(&headers);

            let body_bytes = resp.bytes().await?.to_vec();

            // On first attempt, check for badNonce and retry (RFC 8555 §6.5)
            if attempt == 0
                && status == reqwest::StatusCode::BAD_REQUEST
                && let Ok(err) = serde_json::from_slice::<AcmeError>(&body_bytes)
                && err
                    .error_type
                    .as_ref()
                    .is_some_and(AcmeErrorType::is_bad_nonce)
            {
                warn!("Received badNonce - retrying with fresh nonce");
                continue;
            }

            return Ok(AcmeResponse {
                status,
                headers,
                body: body_bytes,
            });
        }
        bail!("signed request to {url} failed after badNonce retry");
    }
}

/// What the CA did with a CSR.
pub(crate) enum Submission {
    /// It issues a certificate, or has done so. The order tells which.
    Accepted(Box<Order>),
    /// It did not get the CSR, or refused it for this reason. There is no
    /// certificate.
    Refused(anyhow::Error),
}

impl AcmeClient {
    /// Create a new client by fetching the ACME directory.
    ///
    /// When `danger_accept_invalid_certs` is `true`, TLS certificate
    /// verification is disabled.  **Only use for testing** (e.g. Pebble).
    /// `connect_timeout_secs` is forwarded to the HTTP client.
    ///
    /// # Errors
    ///
    /// Fails if the directory URL or any advertised endpoint URL fails
    /// validation, building the HTTP client fails, the GET fails, the server
    /// returns a non-2xx status, or the body is not a valid directory object.
    // cancel-safe: GET /directory is idempotent and read-only.
    pub(crate) async fn new(
        directory_url: &str,
        account_key: AccountKey,
        tls: TlsPolicy,
        connect_timeout_secs: u64,
        network: NetworkPolicy,
    ) -> Result<Self> {
        // Self-protecting boundary: every caller today pre-validates, but the
        // connect-time resolver only screens IPs — it would not catch an
        // http:// downgrade, userinfo, or an over-long URL.
        validate_acme_url(directory_url, tls, network)
            .with_context(|| format!("invalid directory URL {directory_url:?}"))?;
        let http = build_http_client(tls, connect_timeout_secs, network)?;

        info!("Fetching ACME directory from {}", directory_url);
        let resp = http
            .get(directory_url)
            .send()
            .await
            .context("failed to fetch ACME directory")?;

        let status = resp.status();
        if !status.is_success() {
            let body = resp.bytes().await.unwrap_or_default();
            bail!(
                "ACME directory request failed (HTTP {status}): {}",
                sanitize::untrusted_block(&body)
            );
        }

        let directory: Directory = resp.json().await.context("failed to parse directory")?;
        debug!(?directory, "ACME directory loaded");

        let insecure = tls.accepts_invalid_certs();
        let allow_private = network.allows_private();
        for (label, url) in [
            ("newNonce", directory.new_nonce.as_str()),
            ("newAccount", directory.new_account.as_str()),
            ("newOrder", directory.new_order.as_str()),
            ("keyChange", directory.key_change.as_str()),
        ] {
            validate_acme_url(url, tls, network)
                .with_context(|| format!("ACME directory advertises invalid {label} URL"))?;
        }
        if let Some(endpoint) = directory.new_authz.as_ref() {
            validate_acme_url(endpoint.as_str(), tls, network)
                .with_context(|| "ACME directory advertises invalid newAuthz URL".to_owned())?;
        }
        if let Some(endpoint) = directory.revoke_cert.as_ref() {
            validate_acme_url(endpoint.as_str(), tls, network)
                .with_context(|| "ACME directory advertises invalid revokeCert URL".to_owned())?;
        }
        if let Some(endpoint) = directory.renewal_info.as_ref() {
            validate_acme_url(endpoint.as_str(), tls, network)
                .with_context(|| "ACME directory advertises invalid renewalInfo URL".to_owned())?;
        }

        Ok(Self {
            directory,
            transport: Transport {
                http,
                account_key,
                nonce: None,
                account_url: None,
                insecure,
                allow_private,
            },
        })
    }

    // ── Accessors ───────────────────────────────────────────────────────

    /// Set the account URL used as the JWS `kid` on subsequent signed requests;
    /// `newAccount` requests still sign with the inline JWK.
    pub(crate) fn set_account_url(&mut self, url: Url) {
        self.transport.account_url = Some(url);
    }

    /// Return the account URL as a string, or `None` if no account URL is set.
    pub(crate) fn account_url(&self) -> Option<&str> {
        self.transport.account_url.as_ref().map(Url::as_str)
    }

    /// Borrow the account signing key used for JWS signing and key authorizations.
    pub(crate) const fn account_key(&self) -> &AccountKey {
        &self.transport.account_key
    }

    // ── Account operations (RFC 8555 §7.3) ──────────────────────────────

    /// Create (or look up) an ACME account.
    ///
    /// If `eab` is `Some((kid, hmac_key))`, an External Account Binding
    /// (RFC 8555 §7.3.4) is included in the request.
    ///
    /// # Errors
    ///
    /// Fails if EAB signing fails, the server requires EAB but none was given,
    /// request serialization or the signed POST fails, the CA returns an HTTP
    /// error, the `Location` header is missing, invalid, or rejected by policy,
    /// or the response body is not a valid account object.
    // NOT cancel-safe: POST newAccount creates/looks-up account on CA. Drop
    // mid-flight may leave a half-registered account; caller must re-issue with
    // onlyReturnExisting=true to recover.
    pub(crate) async fn create_account(
        &mut self,
        contact: Option<Vec<String>>,
        terms_of_service_agreed: bool,
        eab: Option<(&str, &secrecy::SecretSlice<u8>)>,
    ) -> Result<Account> {
        info!("Creating/looking-up ACME account");

        let eab_binding = if let Some((kid, hmac_key)) = eab {
            Some(self.transport.account_key.sign_eab(
                kid,
                hmac_key,
                self.directory.new_account.as_str(),
            )?)
        } else if self
            .directory
            .meta
            .as_ref()
            .and_then(|meta| meta.external_account_required)
            .unwrap_or(false)
        {
            bail!(
                "server requires External Account Binding \
                 (externalAccountRequired: true). `run` and `account` need \
                 --eab-kid and --eab-hmac-key every time. For other commands, \
                 register this account key once with \
                 `account --eab-kid <KID> --eab-hmac-key <KEY>`, then repeat \
                 the command without --agree-tos or with --account-url <URL>"
            );
        } else {
            None
        };

        let payload = serde_json::to_string(&NewAccountRequest {
            terms_of_service_agreed: Some(terms_of_service_agreed),
            contact,
            external_account_binding: eab_binding,
            only_return_existing: None,
        })?;
        let resp = self
            .transport
            .signed_request_force_jwk(
                &self.directory.new_account,
                &self.directory.new_nonce,
                &payload,
            )
            .await?;
        resp.ensure_success()?;

        let account_url = {
            let (tls, net) = self.transport.url_policies();
            resp.validated_location(tls, net)?
        };
        info!("Account URL: {account_url}");
        self.transport.account_url = Some(account_url);

        resp.json()
    }

    /// Look up the existing account for this key without ever creating one
    /// (RFC 8555 §7.3.1 `onlyReturnExisting`).
    ///
    /// Unlike [`AcmeClient::create_account`] this sends no `termsOfServiceAgreed`,
    /// so it cannot accept a CA's terms on the operator's behalf. Commands whose
    /// intent is read or maintenance use this; registration stays explicit.
    ///
    /// # Errors
    ///
    /// Fails if request serialization or the signed POST fails, if the CA
    /// answers `accountDoesNotExist` or another HTTP error, or if the
    /// `Location` header is missing, invalid, or rejected by policy, or the
    /// body is not a valid account object.
    // NOT cancel-safe: nonce-consuming POST. No account is created either way,
    // so a cancelled lookup is safe to retry.
    pub(crate) async fn lookup_account(&mut self) -> Result<Account> {
        info!("Looking up existing ACME account");
        let payload = serde_json::to_string(&NewAccountRequest {
            terms_of_service_agreed: None,
            contact: None,
            external_account_binding: None,
            only_return_existing: Some(true),
        })?;
        let resp = self
            .transport
            .signed_request_force_jwk(
                &self.directory.new_account,
                &self.directory.new_nonce,
                &payload,
            )
            .await?;

        // Must run before `ensure_success`, which flattens the typed problem
        // document into an opaque string and loses the variant we key on.
        if resp.status.is_client_error()
            && let Ok(err) = serde_json::from_slice::<AcmeError>(&resp.body)
            && err
                .error_type
                .as_ref()
                .is_some_and(|kind| *kind == AcmeErrorType::AccountDoesNotExist)
        {
            bail!(
                "no ACME account is registered for this key. \
                 Pass --account-url <URL> if you already know it, or --agree-tos \
                 to register a new account now (this accepts the CA's terms of service)"
            );
        }
        resp.ensure_success()?;

        let account_url = {
            let (tls, net) = self.transport.url_policies();
            resp.validated_location(tls, net)?
        };
        info!("Account URL: {account_url}");
        self.transport.account_url = Some(account_url);

        resp.json()
    }

    /// Deactivate the current account (RFC 8555 §7.3.6).
    ///
    /// # Errors
    ///
    /// Fails if no account URL is set, request serialization or the signed POST
    /// fails, the CA returns an HTTP error, or the body is not a valid account.
    // NOT cancel-safe: irreversibly deactivates the account on the CA.
    pub(crate) async fn deactivate_account(&mut self) -> Result<Account> {
        let url: Url = self
            .transport
            .account_url
            .clone()
            .context("account URL not set - create an account first")?;
        info!("Deactivating account: {url}");

        let payload = serde_json::to_string(&DeactivateAccountRequest {
            status: "deactivated".into(),
        })?;
        let resp = self
            .transport
            .signed_request(&url, &self.directory.new_nonce, &payload)
            .await?;
        resp.ensure_success()?;
        resp.json()
    }

    // ── Order operations (RFC 8555 §7.4) ────────────────────────────────

    /// Submit a new order.  Returns `(order, order_url)`.
    ///
    /// # Errors
    ///
    /// Fails if building or sending the order request fails, the CA returns an
    /// HTTP error, the `Location` header is missing, invalid, or rejected by
    /// policy, or the body is not a valid order.
    // NOT cancel-safe: creates a new order on the CA (rate-limit consuming).
    pub(crate) async fn new_order(
        &mut self,
        identifiers: Vec<Identifier>,
        profile: Option<impl Into<String>>,
    ) -> Result<(Order, Url)> {
        let resp = self
            .post_new_order(identifiers, None, profile.map(Into::into))
            .await?;
        self.read_new_order(&resp)
    }

    /// Submit a replacement order (ARI, RFC 9773 §5).
    ///
    /// `replaces` is the ARI certID of the certificate being replaced. Returns
    /// `None` if the CA answers `alreadyReplaced`: it has issued, or is
    /// issuing, a replacement, so only an order without `replaces` can succeed.
    ///
    /// # Errors
    ///
    /// Fails if building or sending the order request fails, or the response
    /// is an HTTP error, has a missing, invalid, or policy-rejected `Location`
    /// header, or is not a valid order. An `alreadyReplaced` client-error
    /// response returns `Ok(None)`.
    // NOT cancel-safe: creates a new (replaces) order on the CA per RFC 9773.
    pub(crate) async fn new_order_replacing(
        &mut self,
        identifiers: Vec<Identifier>,
        replaces: impl Into<String>,
        profile: Option<impl Into<String>>,
    ) -> Result<Option<(Order, Url)>> {
        let resp = self
            .post_new_order(identifiers, Some(replaces.into()), profile.map(Into::into))
            .await?;
        // Must run before `ensure_success`, which flattens the typed problem
        // document into an opaque string and loses the variant we key on.
        if resp.status.is_client_error()
            && let Ok(err) = serde_json::from_slice::<AcmeError>(&resp.body)
            && err.error_type == Some(AcmeErrorType::AlreadyReplaced)
        {
            warn!("The CA refused the replacement order: {err}");
            return Ok(None);
        }
        self.read_new_order(&resp).map(Some)
    }

    /// Serialize a new-order request and POST it to the directory's `newOrder` URL.
    ///
    /// # Errors
    ///
    /// Fails if serializing the request or the signed POST fails.
    // NOT cancel-safe: inner POST newOrder; same semantics as new_order.
    async fn post_new_order(
        &mut self,
        identifiers: Vec<Identifier>,
        replaces: Option<String>,
        profile: Option<String>,
    ) -> Result<AcmeResponse> {
        if replaces.is_some() {
            info!("Creating replacement order (ARI)");
        } else {
            info!("Creating new order");
        }
        let payload = serde_json::to_string(&NewOrderRequest {
            identifiers,
            not_before: None,
            not_after: None,
            replaces,
            profile,
        })?;
        self.transport
            .signed_request(
                &self.directory.new_order,
                &self.directory.new_nonce,
                &payload,
            )
            .await
    }

    /// Validate a new-order response and extract the order and its URL.
    ///
    /// # Errors
    ///
    /// Fails if the response has an HTTP error status, the `Location` header
    /// is missing, invalid, or rejected by policy, or the body is not a valid
    /// order.
    fn read_new_order(&self, resp: &AcmeResponse) -> Result<(Order, Url)> {
        resp.ensure_success()?;

        let order_url = {
            let (tls, net) = self.transport.url_policies();
            resp.validated_location(tls, net)?
        };
        info!("Order URL: {order_url}");
        let order: Order = resp.json()?;
        Ok((order, order_url))
    }

    /// Finalize an order by submitting a CSR (RFC 8555 §7.4).
    ///
    /// Returns [`Submission::Refused`] only if there is certainly no certificate.
    ///
    /// # Errors
    ///
    /// Fails if nobody can tell whether the CA has accepted the CSR: the signed
    /// POST fails, the CA returns an HTTP error that is not a clear refusal, or
    /// the body is not a valid order.
    // NOT cancel-safe: submits CSR; CA begins issuance. Drop mid-flight may
    // still produce a certificate on the CA side that the client never sees.
    pub(crate) async fn finalize_order(
        &mut self,
        finalize_url: &Url,
        csr_der: &[u8],
    ) -> Result<Submission> {
        info!("Finalizing order");
        let payload = serde_json::to_string(&FinalizeRequest {
            csr: URL_SAFE_NO_PAD.encode(csr_der),
        })?;
        let new_nonce = &self.directory.new_nonce;
        if let Err(error) = self.transport.prepare(finalize_url, new_nonce).await {
            return Ok(Submission::Refused(error));
        }
        let resp = self
            .transport
            .signed_request(finalize_url, new_nonce, &payload)
            .await?;
        let answer = resp.ensure_success();
        if resp.status.is_client_error()
            && let Err(error) = answer
        {
            let problem = serde_json::from_slice::<AcmeError>(&resp.body).ok();
            let kind = problem.and_then(|document| document.error_type);
            return if kind.is_some_and(|reason| reason.is_clear_refusal()) {
                Ok(Submission::Refused(error))
            } else {
                Err(error)
            };
        }
        answer?;
        resp.json().map(Box::new).map(Submission::Accepted)
    }

    /// Poll an order's current status (POST-as-GET).
    ///
    /// # Errors
    ///
    /// Fails for the same reasons as [`Self::poll_order_with_retry_after`].
    // NOT cancel-safe: POST-as-GET still consumes a nonce, but order state is
    // unaffected; safe to retry.
    pub(crate) async fn poll_order(&mut self, order_url: &Url) -> Result<Order> {
        Ok(self.poll_order_with_retry_after(order_url).await?.0)
    }

    /// Poll an order's current status, returning the server-suggested
    /// `Retry-After` delay (RFC 8555 §7.4 / RFC 9110 §10.2.3) if present.
    ///
    /// # Errors
    ///
    /// Fails if the signed POST fails, the CA returns an HTTP error, or the
    /// body is not a valid order.
    // NOT cancel-safe: consumes a nonce per poll; order state read-only but
    // nonce leakage on cancel.
    pub(crate) async fn poll_order_with_retry_after(
        &mut self,
        order_url: &Url,
    ) -> Result<(Order, Option<Duration>)> {
        debug!("Polling order: {order_url}");
        let resp = self
            .transport
            .signed_request(order_url, &self.directory.new_nonce, "")
            .await?;
        resp.ensure_success()?;
        let retry_after = parse_retry_after(&resp.headers);
        let order: Order = resp.json()?;
        Ok((order, retry_after))
    }

    // ── Authorization & challenge (RFC 8555 §7.5) ───────────────────────

    /// Fetch an authorization object (POST-as-GET).
    ///
    /// # Errors
    ///
    /// Fails for the same reasons as
    /// [`Self::get_authorization_with_retry_after`].
    // NOT cancel-safe: nonce-consuming POST-as-GET; authz state read-only.
    pub(crate) async fn get_authorization(&mut self, authz_url: &Url) -> Result<Authorization> {
        Ok(self.get_authorization_with_retry_after(authz_url).await?.0)
    }

    /// Fetch an authorization, returning the server-suggested `Retry-After`
    /// delay (RFC 8555 §7.5.1) if present. Mirrors the `poll_order` /
    /// `poll_order_with_retry_after` pair.
    ///
    /// # Errors
    ///
    /// Fails if the signed POST fails, the CA returns an HTTP error, or the body
    /// is not a valid authorization.
    // NOT cancel-safe: nonce-consuming POST-as-GET; authz state read-only.
    pub(crate) async fn get_authorization_with_retry_after(
        &mut self,
        authz_url: &Url,
    ) -> Result<(Authorization, Option<Duration>)> {
        debug!("Fetching authorization: {authz_url}");
        let resp = self
            .transport
            .signed_request(authz_url, &self.directory.new_nonce, "")
            .await?;
        resp.ensure_success()?;
        let retry_after = parse_retry_after(&resp.headers);
        let authz: Authorization = resp.json()?;
        validate_server_identifier(&authz.identifier)?;
        Ok((authz, retry_after))
    }

    /// Indicate to the server that a challenge is ready (RFC 8555 §7.5.1).
    ///
    /// The payload is an empty JSON object `{}`.
    ///
    /// # Errors
    ///
    /// Fails if the signed POST fails, the CA returns an HTTP error, or the
    /// body is not a valid challenge.
    // NOT cancel-safe: triggers CA-side validation attempt; drop mid-flight
    // may still cause the CA to attempt validation against the deployed token.
    pub(crate) async fn respond_to_challenge(&mut self, challenge_url: &Url) -> Result<Challenge> {
        info!("Responding to challenge: {challenge_url}");
        let resp = self
            .transport
            .signed_request(challenge_url, &self.directory.new_nonce, "{}")
            .await?;
        resp.ensure_success()?;
        resp.json()
    }

    // ── Certificate (RFC 8555 §7.4.2, §7.6) ────────────────────────────

    /// Download the issued certificate chain (POST-as-GET).
    ///
    /// # Errors
    ///
    /// Fails if the signed POST fails, the CA returns an HTTP error, or the
    /// response body is not valid UTF-8.
    // NOT cancel-safe: nonce-consuming POST-as-GET; cert payload itself is
    // immutable, so retry is safe.
    pub(crate) async fn download_certificate(&mut self, cert_url: &Url) -> Result<String> {
        info!("Downloading certificate from {cert_url}");
        let resp = self
            .transport
            .signed_request(cert_url, &self.directory.new_nonce, "")
            .await?;
        resp.ensure_success()?;
        String::from_utf8(resp.body).context("certificate response is not valid UTF-8")
    }

    /// Roll over the account key (RFC 8555 §7.3.5).
    ///
    /// Replaces the current signing key with `new_key`.  The request is a
    /// nested JWS: the outer JWS is signed by the **old** (current) key
    /// and the inner JWS is signed by the **new** key.
    ///
    /// # Errors
    ///
    /// Fails if no account URL is set, building the inner payload or JWS fails
    /// (JWK conversion, serialization, signing), the signed POST fails, or the
    /// CA returns an HTTP error.
    // NOT cancel-safe: rotates the account key on the CA. Drop mid-flight may
    // leave the CA with the new key active while the client still believes it
    // holds the old one - manual reconciliation required.
    pub(crate) async fn key_change(&mut self, new_key: &AccountKey) -> Result<()> {
        let account_url = self
            .transport
            .account_url
            .as_ref()
            .map(Url::as_str)
            .context("account URL not set - create an account first")?;

        info!("Rolling over account key (key-change)");

        // Inner payload: { "account": "<account-url>", "oldKey": <old-JWK> }
        let inner_payload = serde_json::to_string(&serde_json::json!({
            "account": account_url,
            "oldKey": self.transport.account_key.jwk()?,
        }))?;

        // Inner JWS signed by the NEW key (header has alg + jwk of new key + url)
        let inner_jws =
            new_key.sign_key_change_inner(&inner_payload, self.directory.key_change.as_str())?;

        // Outer JWS: POST to keyChange URL, payload is the inner JWS string
        let resp = self
            .transport
            .signed_request(
                &self.directory.key_change,
                &self.directory.new_nonce,
                &inner_jws,
            )
            .await?;
        resp.ensure_success()?;

        info!("Key rollover successful");
        Ok(())
    }

    /// Pre-authorize an identifier (RFC 8555 §7.4.1).
    ///
    /// Sends a POST to the `newAuthz` endpoint before creating an order.
    /// Returns `(authorization, authz_url)`.
    ///
    /// # Errors
    ///
    /// Fails if the directory has no `newAuthz` URL, serialization or the
    /// signed POST fails, the CA returns an HTTP error, the `Location` header
    /// is missing, invalid, or rejected by policy, or the body is not a valid
    /// authorization.
    // NOT cancel-safe: creates a new authz on the CA (pre-authorization flow).
    pub(crate) async fn new_authorization(
        &mut self,
        identifier: Identifier,
    ) -> Result<(Authorization, Url)> {
        let new_authz = self
            .directory
            .new_authz
            .as_ref()
            .context("server does not support pre-authorization (no newAuthz in directory)")?;
        info!(
            "Pre-authorizing identifier: {} ({})",
            identifier.value_str(),
            identifier.type_str()
        );
        let payload = serde_json::to_string(&NewAuthorizationRequest { identifier })?;
        let resp = self
            .transport
            .signed_request(new_authz, &self.directory.new_nonce, &payload)
            .await?;
        resp.ensure_success()?;
        let authz_url = {
            let (tls, net) = self.transport.url_policies();
            resp.validated_location(tls, net)?
        };
        let authz: Authorization = resp.json()?;
        validate_server_identifier(&authz.identifier)?;
        Ok((authz, authz_url))
    }

    /// The URL for revocation requests, from the directory.
    ///
    /// # Errors
    ///
    /// Fails if the directory has none, because the server offers no revocation.
    pub(crate) fn revoke_url(&self) -> Result<&Url> {
        self.directory.revoke_cert.as_ref().context(
            "this ACME server does not offer certificate revocation \
             (its directory has no revokeCert URL)",
        )
    }

    /// Revoke a certificate (RFC 8555 §7.6).
    ///
    /// # Errors
    ///
    /// Fails if the directory has no `revokeCert` URL, serialization or the
    /// signed POST fails, or the CA returns an HTTP error.
    // NOT cancel-safe: irreversibly revokes the certificate. CA may complete
    // revocation even if the client drops mid-flight.
    pub(crate) async fn revoke_certificate(
        &mut self,
        cert_der: &[u8],
        reason: Option<u8>,
    ) -> Result<()> {
        let revoke_url = self.revoke_url()?.clone();
        info!("Revoking certificate");
        let payload = serde_json::to_string(&RevokeCertRequest {
            certificate: URL_SAFE_NO_PAD.encode(cert_der),
            reason,
        })?;
        let resp = self
            .transport
            .signed_request(&revoke_url, &self.directory.new_nonce, &payload)
            .await?;
        resp.ensure_success()?;
        Ok(())
    }

    // ── ACME Renewal Information (RFC 9773) ─────────────────────────────

    /// Fetch renewal information for a certificate (RFC 9773 §4.1).
    ///
    /// Returns the suggested renewal window and an optional `Retry-After`
    /// value (in seconds) from the response header.
    ///
    /// Per RFC 9773 §4.1+§6, the ARI lookup is an **unauthenticated GET**
    /// — it MUST NOT be a POST-as-GET, and it MUST NOT require an account.
    /// This means the call does not consume a nonce and is safe to issue
    /// before `create_account`.
    ///
    /// Only integer delta-seconds are parsed from `Retry-After`; an HTTP-date
    /// or malformed value yields `None`.
    ///
    /// # Errors
    ///
    /// Fails if the directory has no `renewalInfo` URL, the certificate cannot
    /// be parsed or its Authority Key Identifier is missing, unparseable, or
    /// has no `keyIdentifier`, the renewalInfo URL is a cannot-be-a-base URL
    /// or fails URL validation, the GET fails or reading its body fails, the CA
    /// returns an HTTP error, the body is not a valid renewal-info object, or
    /// the suggested window has invalid RFC 3339 timestamps or `end <= start`.
    // cancel-safe: unauthenticated GET; no nonce consumption, no server-side
    // state mutation.
    pub(crate) async fn get_renewal_info(
        &self,
        cert_der: &[u8],
    ) -> Result<(RenewalInfo, Option<u64>)> {
        let base_url = self
            .directory
            .renewal_info
            .as_ref()
            .context("server does not support ARI (no renewalInfo in directory)")?;

        let cert_id = compute_cert_id(cert_der)?;
        let mut joined = base_url.clone();
        let _: &mut url::PathSegmentsMut<'_> = joined
            .path_segments_mut()
            .map_err(|()| anyhow::anyhow!("renewalInfo URL is a cannot-be-a-base URL"))?
            .push(&cert_id);
        info!("Fetching ARI renewal info: {joined}");

        let url_str = joined.as_str();
        {
            let (tls, net) = self.transport.url_policies();
            validate_acme_url(url_str, tls, net)
        }
        .with_context(|| format!("ARI renewalInfo URL failed validation: {url_str}"))?;

        let resp = self
            .transport
            .http
            .get(url_str)
            .send()
            .await
            .context("ARI renewalInfo GET request failed")?;

        let status = resp.status();
        let headers = resp.headers().clone();
        let body_bytes = resp.bytes().await?.to_vec();
        let parsed = AcmeResponse {
            status,
            headers,
            body: body_bytes,
        };
        parsed.ensure_success()?;

        let retry_after = parsed
            .headers
            .get("retry-after")
            .and_then(|header| header.to_str().ok())
            .and_then(|text| text.parse::<u64>().ok());

        let info: RenewalInfo = parsed.json()?;
        info.validate_window()?;
        Ok((info, retry_after))
    }

    /// Check whether the server supports ARI (has `renewalInfo` in directory).
    #[must_use]
    pub(crate) const fn supports_ari(&self) -> bool {
        self.directory.renewal_info.is_some()
    }

    /// Return the advertised profiles (name → description), if any
    /// (draft-ietf-acme-profiles-01 §3).
    pub(crate) fn available_profiles(&self) -> Option<&HashMap<String, String>> {
        let meta = self.directory.meta.as_ref()?;
        meta.profiles.as_ref()
    }
}

// ── ARI certID computation (RFC 9773 §4.1) ─────────────────────────────────

/// Compute the ARI certID: `base64url(AKI) "." base64url(Serial)`.
///
/// - AKI = raw bytes of the keyIdentifier from the Authority Key Identifier extension
/// - Serial = DER encoding of the certificate's serial number (as a signed INTEGER)
///
/// # Errors
///
/// Fails if `cert_der` is not a valid X.509 certificate, the certificate has
/// no Authority Key Identifier extension, that extension cannot be parsed,
/// or it has no `keyIdentifier`.
#[expect(
    clippy::wildcard_enum_match_arm,
    reason = "the enum belongs to x509-parser and may grow"
)]
pub(crate) fn compute_cert_id(cert_der: &[u8]) -> Result<String> {
    use x509_parser::prelude::{FromDer as _, ParsedExtension, X509Certificate, oid_registry};

    let (_, cert) = X509Certificate::from_der(cert_der)
        .map_err(|error| anyhow::anyhow!("failed to parse X.509 certificate: {error}"))?;

    // Extract Authority Key Identifier (OID 2.5.29.35)
    let aki_ext = cert
        .extensions()
        .iter()
        .find(|ext| ext.oid == oid_registry::OID_X509_EXT_AUTHORITY_KEY_IDENTIFIER)
        .context("certificate has no Authority Key Identifier extension")?;

    let aki = match aki_ext.parsed_extension() {
        ParsedExtension::AuthorityKeyIdentifier(aki) => aki
            .key_identifier
            .as_ref()
            .context("AKI extension has no keyIdentifier")?,
        _ => anyhow::bail!("failed to parse Authority Key Identifier extension"),
    };

    // Serial number: encode as DER INTEGER
    let serial = cert.raw_serial();

    let aki_b64 = URL_SAFE_NO_PAD.encode(aki.0);
    let serial_b64 = URL_SAFE_NO_PAD.encode(serial);

    Ok(format!("{aki_b64}.{serial_b64}"))
}

// ── Regression tests ────────────────────────────────────────────────────────
//
// These tests guard the fix for the ARI double-newAccount bug. Before the
// fix, `Transport::signed_request` chose `jwk` vs `kid` purely on whether
// `account_url` was `Some`. Calling `create_account` twice on the same
// client (e.g. with `--ari` doing a precheck) then signed the second
// newAccount with `kid`, which step-ca correctly rejects with HTTP 400
// "jwk expected in protected header" (RFC 8555 §6.2).
#[cfg(test)]
mod regression_tests {
    #![expect(
        clippy::missing_errors_doc,
        clippy::missing_panics_doc,
        clippy::panic_in_result_fn,
        reason = "a test fails by panicking and has no published docs"
    )]
    use super::*;
    use crate::jws::KeyAlgorithm;
    use crate::test_support::{Route, collect_captured, spawn_mock};
    use anyhow::anyhow;

    use tokio::net::TcpListener;

    fn directory_json(port: u16, include_ari: bool) -> Vec<u8> {
        let ari = if include_ari {
            format!(",\"renewalInfo\":\"http://127.0.0.1:{port}/renewalInfo\"")
        } else {
            String::new()
        };
        format!(
            "{{\"newNonce\":\"http://127.0.0.1:{port}/new-nonce\",\
             \"newAccount\":\"http://127.0.0.1:{port}/new-account\",\
             \"newOrder\":\"http://127.0.0.1:{port}/new-order\",\
             \"revokeCert\":\"http://127.0.0.1:{port}/revoke-cert\",\
             \"keyChange\":\"http://127.0.0.1:{port}/key-change\"\
             {ari}}}"
        )
        .into_bytes()
    }

    fn protected_header_of(body: &[u8]) -> Result<serde_json::Value> {
        let flat: serde_json::Value = serde_json::from_slice(body)?;
        let protected_b64 = flat
            .get("protected")
            .and_then(serde_json::Value::as_str)
            .ok_or_else(|| anyhow!("no protected field"))?;
        let bytes = URL_SAFE_NO_PAD.decode(protected_b64)?;
        Ok(serde_json::from_slice(&bytes)?)
    }

    async fn build_client(port: u16) -> Result<AcmeClient> {
        let (tls, net) = policies_from_cli_flags(NetFlags {
            insecure: true,
            allow_private_network: true,
        });
        let key = AccountKey::generate(KeyAlgorithm::Es256)?;
        let url = format!("http://127.0.0.1:{port}/directory");
        AcmeClient::new(&url, key, tls, 5, net).await
    }

    fn account_routes(port: u16, include_ari: bool) -> Vec<Route> {
        vec![
            Route {
                method: "GET",
                path_prefix: "/directory",
                status_line: "HTTP/1.1 200 OK",
                extra_headers: vec![("content-type".into(), "application/json".into())],
                body: directory_json(port, include_ari),
            },
            Route {
                method: "HEAD",
                path_prefix: "/new-nonce",
                status_line: "HTTP/1.1 200 OK",
                extra_headers: vec![],
                body: vec![],
            },
            Route {
                method: "POST",
                path_prefix: "/new-account",
                status_line: "HTTP/1.1 201 Created",
                extra_headers: vec![
                    (
                        "Location".into(),
                        format!("http://127.0.0.1:{port}/account/1"),
                    ),
                    ("content-type".into(), "application/json".into()),
                ],
                body: br#"{"status":"valid"}"#.to_vec(),
            },
        ]
    }

    /// Some CAs offer no revocation, so their directory has no `revokeCert`.
    #[tokio::test]
    async fn directory_without_revoke_cert() -> Result<()> {
        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let port = listener.local_addr()?.port();
        let mut routes = account_routes(port, false);
        let mut directory: serde_json::Value =
            serde_json::from_slice(&directory_json(port, false))?;
        drop(
            directory
                .as_object_mut()
                .ok_or_else(|| anyhow!("directory is an object"))?
                .remove("revokeCert"),
        );
        routes
            .first_mut()
            .ok_or_else(|| anyhow!("directory route"))?
            .body = serde_json::to_vec(&directory)?;
        let captured = spawn_mock(listener, routes);

        let mut client = build_client(port).await?;
        drop(client.create_account(None, true, None).await?);
        let requests_before = collect_captured(&captured)?.len();
        let err = client
            .revoke_certificate(b"any", None)
            .await
            .err()
            .ok_or_else(|| anyhow!("revocation must fail"))?;
        assert!(
            format!("{err:#}").contains("does not offer certificate revocation"),
            "{err:#}"
        );
        assert_eq!(
            collect_captured(&captured)?.len(),
            requests_before,
            "no request may be sent"
        );
        Ok(())
    }

    /// `run` and `account` take EAB options. The other commands that reach
    /// `create_account` do not, so the advice must work for them too.
    #[tokio::test]
    async fn eab_required_error_helps_every_command() -> Result<()> {
        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let port = listener.local_addr()?.port();
        let mut directory: serde_json::Value =
            serde_json::from_slice(&directory_json(port, false))?;
        drop(
            directory
                .as_object_mut()
                .ok_or_else(|| anyhow!("directory is an object"))?
                .insert(
                    "meta".to_owned(),
                    serde_json::json!({ "externalAccountRequired": true }),
                ),
        );
        let mut routes = account_routes(port, false);
        routes
            .first_mut()
            .ok_or_else(|| anyhow!("directory route"))?
            .body = serde_json::to_vec(&directory)?;
        let _captured = spawn_mock(listener, routes);

        let mut client = build_client(port).await?;
        let err = client
            .create_account(None, true, None)
            .await
            .err()
            .ok_or_else(|| anyhow!("the CA requires EAB"))?
            .to_string();
        for part in [
            "`run` and `account` need --eab-kid and --eab-hmac-key every time",
            "`account --eab-kid <KID> --eab-hmac-key <KEY>`",
            "without --agree-tos",
            "--account-url <URL>",
        ] {
            assert!(err.contains(part), "missing {part:?} in: {err}");
        }

        // The advice for the other commands: a lookup needs no EAB.
        drop(client.lookup_account().await?);
        assert!(client.account_url().is_some());
        Ok(())
    }

    // ── T1 ──────────────────────────────────────────────────────────────
    #[tokio::test]
    async fn create_account_signs_with_jwk_even_when_account_url_set() -> Result<()> {
        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let port = listener.local_addr()?.port();
        let captured = spawn_mock(listener, account_routes(port, false));

        let mut client = build_client(port).await?;
        drop(client.create_account(None, true, None).await?);

        let posts: Vec<_> = collect_captured(&captured)?
            .into_iter()
            .filter(|request| request.method == "POST" && request.path == "/new-account")
            .collect();
        assert_eq!(posts.len(), 1, "expected exactly one POST /new-account");
        let first = posts.first().ok_or_else(|| anyhow!("no post"))?;
        let header = protected_header_of(&first.body)?;
        assert!(
            header.get("jwk").is_some(),
            "newAccount protected header must contain `jwk` (RFC 8555 §6.2), got: {header}"
        );
        assert!(
            header.get("kid").is_none(),
            "newAccount protected header must NOT contain `kid`, got: {header}"
        );
        Ok(())
    }

    // ── T2 ──────────────────────────────────────────────────────────────
    #[tokio::test]
    async fn create_account_twice_still_signs_with_jwk_on_second_call() -> Result<()> {
        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let port = listener.local_addr()?.port();
        let captured = spawn_mock(listener, account_routes(port, false));

        let mut client = build_client(port).await?;

        drop(client.create_account(None, true, None).await?);
        assert!(
            client.account_url().is_some(),
            "account_url should be set after first create_account"
        );

        drop(client.create_account(None, true, None).await?);

        let posts: Vec<_> = collect_captured(&captured)?
            .into_iter()
            .filter(|request| request.method == "POST" && request.path == "/new-account")
            .collect();
        assert_eq!(posts.len(), 2, "expected two POST /new-account calls");

        for (i, post) in posts.iter().enumerate() {
            let header = protected_header_of(&post.body)?;
            assert!(
                header.get("jwk").is_some(),
                "newAccount call #{} must use jwk (RFC 8555 §6.2), got: {header}",
                i + 1
            );
            assert!(
                header.get("kid").is_none(),
                "newAccount call #{} must NOT use kid, got: {header}",
                i + 1
            );
        }
        Ok(())
    }

    // ── T3 ──────────────────────────────────────────────────────────────
    #[tokio::test]
    async fn get_renewal_info_uses_unauthenticated_get() -> Result<()> {
        use rcgen::{
            BasicConstraints, CertificateParams, IsCa, Issuer, KeyPair, PKCS_ECDSA_P256_SHA256,
        };

        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let port = listener.local_addr()?.port();

        let mut routes = account_routes(port, true);
        routes.push(Route {
            method: "GET",
            path_prefix: "/renewalInfo/",
            status_line: "HTTP/1.1 200 OK",
            extra_headers: vec![("content-type".into(), "application/json".into())],
            body: br#"{"suggestedWindow":{"start":"2026-01-01T00:00:00Z","end":"2026-01-02T00:00:00Z"}}"#.to_vec(),
        });
        let captured = spawn_mock(listener, routes);

        // Leaf cert signed by a CA so it carries the AKI extension required
        // by RFC 9773 §4.1 certID computation.
        let issuer_key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256)?;
        let mut issuer_params = CertificateParams::new(vec!["Test CA".into()])?;
        issuer_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        let issuer = Issuer::new(issuer_params, issuer_key);
        let leaf_key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256)?;
        let mut leaf_params = CertificateParams::new(vec!["test.example".into()])?;
        leaf_params.use_authority_key_identifier_extension = true;
        let leaf = leaf_params.signed_by(&leaf_key, &issuer)?;
        let cert_der = leaf.der().to_vec();

        let client = build_client(port).await?;
        // No create_account before the call — verifies the codepath is
        // truly unauthenticated.
        assert!(client.account_url().is_none());
        let (_info, _retry) = client.get_renewal_info(&cert_der).await?;
        assert!(
            client.account_url().is_none(),
            "get_renewal_info must not set account_url"
        );

        let reqs = collect_captured(&captured)?;
        let ari_reqs: Vec<_> = reqs
            .iter()
            .filter(|request| request.path.starts_with("/renewalInfo/"))
            .collect();
        assert_eq!(ari_reqs.len(), 1, "expected one ARI request");
        let ari = ari_reqs.first().ok_or_else(|| anyhow!("no ari"))?;
        assert_eq!(
            ari.method, "GET",
            "ARI must be unauthenticated GET (RFC 9773 §6), not {:?}",
            ari.method
        );
        let any_post_ari = reqs
            .iter()
            .any(|request| request.method == "POST" && request.path.starts_with("/renewalInfo"));
        assert!(!any_post_ari, "ARI must not be a POST");
        Ok(())
    }

    // ── T4 ──────────────────────────────────────────────────────────────
    #[test]
    fn renewal_info_validate_window_rejects_inverted_window() -> Result<()> {
        let json =
            r#"{"suggestedWindow":{"start":"2026-01-02T00:00:00Z","end":"2026-01-01T00:00:00Z"}}"#;
        let info: RenewalInfo = serde_json::from_str(json)?;
        assert!(
            info.validate_window().is_err(),
            "inverted window (end<start) must be rejected"
        );

        let json_equal =
            r#"{"suggestedWindow":{"start":"2026-01-01T00:00:00Z","end":"2026-01-01T00:00:00Z"}}"#;
        let info_equal: RenewalInfo = serde_json::from_str(json_equal)?;
        assert!(
            info_equal.validate_window().is_err(),
            "degenerate window (end==start) must be rejected per RFC 9773 \u{a7}4.2"
        );
        Ok(())
    }

    // ── T5 ──────────────────────────────────────────────────────────────
    #[test]
    fn renewal_info_parses_explanation_url() -> Result<()> {
        let json = r#"{"suggestedWindow":{"start":"2026-01-01T00:00:00Z","end":"2026-01-02T00:00:00Z"},"explanationURL":"https://example.com/why"}"#;
        let info: RenewalInfo = serde_json::from_str(json)?;
        assert!(info.validate_window().is_ok(), "must succeed");
        assert_eq!(
            info.explanation_url.as_deref(),
            Some("https://example.com/why")
        );

        let json_absent =
            r#"{"suggestedWindow":{"start":"2026-01-01T00:00:00Z","end":"2026-01-02T00:00:00Z"}}"#;
        let info_absent: RenewalInfo = serde_json::from_str(json_absent)?;
        assert!(info_absent.explanation_url.is_none());
        Ok(())
    }

    // ── E2 ──────────────────────────────────────────────────────────────
    // A hostile CA problem document must reach the operator scrubbed and
    // capped. Pre-fix this rendered 5832 bytes of stderr with raw CR intact.
    #[tokio::test]
    async fn e2_hostile_problem_detail_is_scrubbed_and_capped() -> Result<()> {
        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let port = listener.local_addr()?.port();

        let hostile_detail = format!(
            "\u{1b}[2J\u{1b}[31mHACKED-BY-CA\u{1b}[0m\rSPOOFED-LINE\u{7} {}",
            "A".repeat(5000)
        );
        let body = serde_json::to_vec(&serde_json::json!({
            "type": "urn:ietf:params:acme:error:malformed",
            "detail": hostile_detail,
            "status": 400_i32,
        }))?;

        let mut routes = account_routes(port, false);
        routes.retain(|route| route.path_prefix != "/new-account");
        routes.push(Route {
            method: "POST",
            path_prefix: "/new-account",
            status_line: "HTTP/1.1 400 Bad Request",
            extra_headers: vec![("content-type".into(), "application/problem+json".into())],
            body,
        });
        let _captured = spawn_mock(listener, routes);

        let mut client = build_client(port).await?;
        let err = client
            .create_account(None, true, None)
            .await
            .err()
            .ok_or_else(|| anyhow!("a 400 problem document must surface as an error"))?;
        let rendered = format!("{err:#}");

        assert!(
            !rendered.bytes().any(|byte| byte < 0x20 || byte == 0x7f),
            "no raw control byte may reach the operator: {rendered:?}"
        );
        assert!(
            rendered.contains("truncated"),
            "an oversize detail must be capped: {rendered}"
        );
        assert!(
            !rendered.contains(&"A".repeat(2000)),
            "the 5000-byte flood must not be echoed in full"
        );
        assert!(
            rendered.contains("HACKED-BY-CA"),
            "printable diagnostic text must survive: {rendered}"
        );
        Ok(())
    }
}

#[cfg(test)]
mod retry_after_tests {
    #![expect(
        clippy::missing_panics_doc,
        reason = "a test fails by panicking and has no published docs"
    )]
    #![expect(clippy::expect_used, reason = "a test fails by panicking")]

    use super::parse_retry_after;
    use core::time::Duration;
    use reqwest::header::{HeaderMap, HeaderValue, RETRY_AFTER};

    fn headers_with(value: &str) -> HeaderMap {
        let mut headers = HeaderMap::new();
        if let Ok(valid) = HeaderValue::from_str(value) {
            drop(headers.insert(RETRY_AFTER, valid));
        }
        headers
    }

    #[test]
    fn w2_parses_delta_seconds() {
        let got = parse_retry_after(&headers_with("30"));
        assert_eq!(got, Some(Duration::from_secs(30)));
    }

    #[test]
    fn w2_parses_imf_fixdate_in_the_future() {
        let future = time::OffsetDateTime::now_utc() + time::Duration::hours(1);
        let fmt = time::macros::format_description!(
            "[weekday repr:short], [day] [month repr:short] [year] [hour]:[minute]:[second] GMT"
        );
        let Ok(rendered) = future.format(&fmt) else {
            return;
        };
        let got = parse_retry_after(&headers_with(&rendered)).expect("future HTTP-date must parse");
        assert!(
            got.as_secs() > 3500 && got.as_secs() <= 3600,
            "expected ~1h, got {got:?}"
        );
    }

    #[test]
    fn w2_past_http_date_yields_none_not_zero() {
        // A stale date must not become Duration::ZERO: that would spin the
        // polling loop instead of falling back to the default cadence.
        let got = parse_retry_after(&headers_with("Sun, 06 Nov 1994 08:49:37 GMT"));
        assert_eq!(got, None);
    }

    #[test]
    fn w2_absent_or_garbage_header_yields_none() {
        assert_eq!(parse_retry_after(&HeaderMap::new()), None);
        assert_eq!(parse_retry_after(&headers_with("not-a-date")), None);
    }
}
