//! ACME challenge handlers for HTTP-01, DNS-01, and TLS-ALPN-01.
//!
//! Each sub-module computes the required proof material per RFC 8555 §8.

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use sha2::{Digest, Sha256};

use crate::jws::AccountKey;
use crate::types::ChallengeToken;

/// Key authorization string (RFC 8555 §8.1):
///   `keyAuthorization = token || '.' || base64url(Thumbprint(accountKey))`.
pub(crate) fn key_authorization(
    token: &ChallengeToken,
    account_key: &AccountKey,
) -> anyhow::Result<String> {
    Ok(format!("{token}.{}", account_key.thumbprint()?))
}

// ── HTTP-01 (RFC 8555 §8.3) ────────────────────────────────────────────────

pub(crate) mod http01 {
    use super::{AccountKey, ChallengeToken, key_authorization};
    use crate::path_guard;
    use alloc::sync::Arc;
    use anyhow::{Context as _, Result, bail};
    use core::net::SocketAddr;
    use std::fs;
    use std::io;
    use std::io::ErrorKind;
    use std::path::{Path, PathBuf};
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
    use tokio::net::TcpListener;
    use tokio::net::TcpStream;
    use tokio::sync::Semaphore;
    use tracing::info;

    /// The key authorization value to serve as the response body.
    pub(crate) fn response_body(
        token: &ChallengeToken,
        account_key: &AccountKey,
    ) -> Result<String> {
        key_authorization(token, account_key)
    }

    /// The well-known path the ACME server will request.
    pub(crate) fn challenge_path(token: &ChallengeToken) -> String {
        format!("/.well-known/acme-challenge/{token}")
    }

    /// The path a challenge token file will be written to under `challenge_dir`.
    ///
    /// The token is a [`ChallengeToken`], which guarantees the RFC 8555 §8.1
    /// `[A-Za-z0-9_-]{1,128}` base64url alphabet — no path-traversal or
    /// separator bytes can appear in the returned path.
    pub(crate) fn challenge_file_path(challenge_dir: &Path, token: &ChallengeToken) -> PathBuf {
        challenge_dir
            .join(".well-known")
            .join("acme-challenge")
            .join(token.as_str())
    }

    /// Write `auth` to a challenge file path produced by [`challenge_file_path`].
    ///
    /// Blocking: callers on the async runtime must wrap this in
    /// `spawn_blocking`. The file is created with `O_NOFOLLOW` where supported
    /// to avoid following an attacker-planted symlink in a shared webroot.
    pub(crate) fn write_challenge_file_blocking(file_path: &Path, auth: &str) -> Result<()> {
        use std::fs::OpenOptions;
        use std::io::Write as _;

        let well_known = file_path
            .parent()
            .with_context(|| format!("challenge path {} has no parent", file_path.display()))?;
        path_guard::check_blocking(file_path)?;
        fs::create_dir_all(well_known).with_context(|| {
            format!(
                "failed to create challenge directory {}",
                well_known.display()
            )
        })?;

        let mut opts = OpenOptions::new();
        let _: &mut OpenOptions = opts.write(true).create(true).truncate(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt as _;
            // 0o644 — challenge file must be world-readable for the webroot
            // mode of HTTP-01 (web server reads as a different user).
            let _: &mut OpenOptions = opts.mode(0o644);
            let _: &mut OpenOptions = opts.custom_flags(libc::O_NOFOLLOW);
        }
        let mut f = opts.open(file_path).with_context(|| {
            format!(
                "failed to open challenge file {} (refused to follow symlink?)",
                file_path.display()
            )
        })?;
        f.write_all(auth.as_bytes())
            .with_context(|| format!("failed to write challenge file {}", file_path.display()))?;
        info!("HTTP-01: wrote challenge to {}", file_path.display());
        Ok(())
    }

    /// Remove a previously written challenge file (best-effort).
    ///
    /// Stays synchronous: the SIGINT cleanup registry drains outside the runtime.
    pub(crate) fn cleanup_challenge_file(path: &Path) {
        match fs::remove_file(path) {
            Ok(()) => info!("HTTP-01: cleaned up {}", path.display()),
            // Never written, or already removed — cleanup is idempotent by design.
            Err(e) if e.kind() == ErrorKind::NotFound => {}
            Err(e) => {
                tracing::warn!("failed to clean up challenge file {}: {e}", path.display());
            }
        }
    }

    /// Try to bind a TCP listener on the given port.
    ///
    /// On `AddrInUse`, suggests `--challenge-dir`. On `PermissionDenied`
    /// for a privileged port (<1024), suggests root/`CAP_NET_BIND_SERVICE`/
    /// reverse-proxy alternatives. Other errors propagate with context.
    // cancel-safe: TCP bind only. Drop releases the listener cleanly.
    pub(crate) async fn bind_or_suggest(port: u16) -> Result<TcpListener> {
        match TcpListener::bind(("0.0.0.0", port)).await {
            Ok(listener) => Ok(listener),
            Err(e) if e.kind() == ErrorKind::AddrInUse => {
                bail!(
                    "port {port} is already in use (reverse proxy or other server?)\n\
                     \n\
                     Hint: use --challenge-dir <DIR> to write the challenge file\n\
                     to a directory your existing web server already serves, e.g.:\n\
                     \n\
                     acme-client-rs run example.com --challenge-dir /var/www/html"
                );
            }
            Err(e) if e.kind() == ErrorKind::PermissionDenied && port < 1024 => {
                bail!(
                    "permission denied binding port {port} (privileged port, requires root or CAP_NET_BIND_SERVICE)\n\
                     \n\
                     Pick one:\n\
                       1. Run as root:           sudo acme-client-rs ...\n\
                       2. Grant the capability:  sudo setcap cap_net_bind_service=+ep $(which acme-client-rs)\n\
                       3. Use a high port behind your reverse proxy:\n\
                          acme-client-rs run example.com --http-port 8080\n\
                          (and proxy /.well-known/acme-challenge/ from :80 to :8080)\n\
                       4. Skip binding entirely and let your existing web server serve the file:\n\
                          acme-client-rs run example.com --challenge-dir /var/www/html"
                );
            }
            Err(e) => {
                Err(e).with_context(|| format!("failed to bind HTTP-01 server on port {port}"))
            }
        }
    }

    /// OWASP response headers (§10), shared so the 200 and 404 paths cannot drift.
    /// A macro, not a `const`: `concat!` accepts only literals.
    ///
    /// Omitted by design: HSTS (RFC 6797 §7.2 — UAs MUST ignore it over the
    /// plaintext that HTTP-01 mandates) and COEP/COOP (document/worker isolation;
    /// this serves an octet-stream to a non-browser validator).
    macro_rules! security_headers {
        () => {
            concat!(
                "X-Content-Type-Options: nosniff\r\n",
                "X-Frame-Options: deny\r\n",
                "Content-Security-Policy: default-src 'none'; frame-ancestors 'none'\r\n",
                "Referrer-Policy: no-referrer\r\n",
                "Permissions-Policy: accelerometer=(), camera=(), geolocation=(), microphone=()\r\n",
                "Cross-Origin-Resource-Policy: same-origin\r\n",
                "X-Permitted-Cross-Domain-Policies: none\r\n",
                "X-DNS-Prefetch-Control: off\r\n",
                "Cache-Control: no-store, max-age=0\r\n",
            )
        };
    }

    /// 404 response for non-matching paths. Static — no per-connection allocation.
    /// Security: no `Server` header to avoid identifying the ACME client.
    const NOT_FOUND_RESPONSE: &[u8] = concat!(
        "HTTP/1.1 404 Not Found\r\n",
        "Content-Length: 0\r\n",
        security_headers!(),
        "Connection: close\r\n\r\n",
    )
    .as_bytes();

    /// Read from `stream` until the request line is complete (terminated by
    /// CRLF), the peer closes, or `buf` is full — whichever comes first.
    /// Returns how many bytes were accumulated into `buf`.
    ///
    /// A single `read` is not sufficient. TCP may deliver the request line
    /// split across segments, and treating the first segment as the whole
    /// request answers a partial `GET /.well-kno` with a 404, failing an
    /// otherwise-valid CA validation probe.
    ///
    /// Carries **no timeout of its own** — by design. The caller wraps this
    /// entire call in one deadline; a per-read deadline here would let a peer
    /// dribble a byte just inside each window and hold the connection, and
    /// its accept-loop semaphore permit, indefinitely.
    ///
    /// Stops at the request line rather than end-of-headers: the request
    /// line is the only thing matched, and waiting for the blank line would
    /// stall on a peer that sends a bare request line and nothing further.
    async fn read_request_line(stream: &mut TcpStream, buf: &mut [u8]) -> io::Result<usize> {
        let mut filled = 0_usize;
        while filled < buf.len() {
            let Some(dst) = buf.get_mut(filled..) else {
                break;
            };
            let n = stream.read(dst).await?;
            if n == 0 {
                break;
            }
            // Rescan from one byte before the new data so a CRLF split
            // across two reads is still found, without re-scanning the
            // whole buffer on every iteration.
            let scan_from = filled.saturating_sub(1);
            filled = filled.saturating_add(n);
            let Some(window) = buf.get(scan_from..filled) else {
                break;
            };
            if window.windows(2).any(|pair| pair == b"\r\n") {
                break;
            }
        }
        Ok(filled)
    }

    /// Serve a single accepted TCP connection: read one request, reply with
    /// the key-authorization body when the path matches, else 404. Errors
    /// are logged at debug level and swallowed — one malformed probe MUST
    /// NOT terminate the listener while other parallel CA validation
    /// probes (e.g. Let's Encrypt multi-perspective: 3+ concurrent
    /// requests) are still in flight.
    // NOT cancel-safe: reads HTTP request and writes response. Drop mid-write
    // leaves CA with a partial response; validation will fail. Intended to run
    // inside a spawned task with abort_handle managed by CleanupRegistry.
    pub(crate) async fn serve_one_connection(
        mut stream: TcpStream,
        addr: SocketAddr,
        auth: &str,
        path: &str,
    ) {
        use tokio::time::{Duration, timeout};
        let mut buf = vec![0_u8; 4096];
        // Slowloris guard: one deadline for the ENTIRE request-line read,
        // never per-read (see read_request_line). CA validation probes
        // complete in well under a second; legitimate traffic doesn't need
        // more.
        let n = match timeout(
            Duration::from_secs(5),
            read_request_line(&mut stream, &mut buf),
        )
        .await
        {
            Ok(Ok(n)) => n,
            Ok(Err(e)) => {
                tracing::debug!("HTTP-01: read from {addr} failed: {e}");
                return;
            }
            Err(_) => {
                tracing::debug!("HTTP-01: read from {addr} timed out");
                return;
            }
        };
        let Some(slice) = buf.get(..n) else {
            tracing::warn!(
                "HTTP-01: read length {n} exceeded buffer invariant (cap={}), dropping {addr}",
                buf.len()
            );
            return;
        };
        let req = String::from_utf8_lossy(slice);
        // Match only the request-target on the request line, never headers or
        // body. Anything looser would serve the key authorization to probes
        // that happen to include the challenge path as a substring elsewhere.
        let request_line = req.split("\r\n").next().unwrap_or("");
        let expected_prefix = format!("GET {path} ");
        // Slowloris guard (write side, mirrors read-side bound at line 163):
        // a peer that opens the TCP recv-window then stops draining must not
        // pin a write task indefinitely. 5s is generous for any legitimate
        // small-body response.
        let write_res = timeout(Duration::from_secs(5), async {
            if request_line.starts_with(&expected_prefix) {
                info!("HTTP-01: serving challenge response to {addr}");
                let resp = format!(
                    concat!(
                        "HTTP/1.1 200 OK\r\n",
                        "Content-Type: application/octet-stream\r\n",
                        "Content-Length: {content_length}\r\n",
                        security_headers!(),
                        "Connection: close\r\n\r\n{body}",
                    ),
                    content_length = auth.len(),
                    body = auth
                );
                stream.write_all(resp.as_bytes()).await?;
            } else {
                stream.write_all(NOT_FOUND_RESPONSE).await?;
            }
            stream.shutdown().await
        })
        .await;
        match write_res {
            Ok(Ok(())) => {}
            Ok(Err(e)) => {
                tracing::debug!("HTTP-01: write to {addr} failed: {e}");
            }
            Err(_) => {
                tracing::debug!("HTTP-01: write to {addr} timed out");
            }
        }
        // Lingering close. `shutdown` above only sent FIN on our write half;
        // the response may still be unacknowledged and the peer may still be
        // sending (headers after the request line, or a slow client that has
        // not finished writing). Dropping the socket with unread bytes in the
        // receive buffer makes the kernel send RST instead of a clean close,
        // which can discard the response we just wrote before the peer ever
        // reads it. Draining to EOF first avoids that. Bounded well below the
        // read/write deadlines: this is politeness, not a path worth holding a
        // semaphore permit for.
        let drain = timeout(Duration::from_secs(1), async {
            let mut sink = [0_u8; 1024];
            loop {
                match stream.read(&mut sink).await {
                    Ok(0) | Err(_) => break,
                    Ok(_) => {}
                }
            }
        })
        .await;
        if drain.is_err() {
            tracing::debug!("HTTP-01: drain of {addr} timed out; closing anyway");
        }
    }

    /// Run the accept loop on `listener`, spawning `serve_one_connection`
    /// per accepted TCP connection so parallel CA validation probes are
    /// served concurrently. Only returns if `accept` itself fails (a fatal
    /// listener error); per-connection errors are logged and swallowed.
    // NOT cancel-safe: infinite accept loop. Drop closes listener and aborts
    // any in-flight serve_one_connection. Designed for spawn + abort_handle.
    pub(crate) async fn run_accept_loop(
        listener: TcpListener,
        auth: String,
        path: String,
    ) -> Result<()> {
        let shared_auth: Arc<str> = Arc::from(auth);
        let shared_path: Arc<str> = Arc::from(path);
        // Cap concurrent in-flight connections to bound FD/task usage during
        // the validation window. 256 is far above the 3-5 parallel probes a
        // CA's multi-perspective validation actually performs.
        let semaphore = Arc::new(Semaphore::new(256));
        loop {
            let (stream, addr) = listener.accept().await?;
            tracing::debug!("HTTP-01: connection from {addr}");
            let task_auth = Arc::clone(&shared_auth);
            let task_path = Arc::clone(&shared_path);
            let Ok(permit) = Arc::clone(&semaphore).try_acquire_owned() else {
                tracing::debug!("HTTP-01: dropping {addr}, connection cap reached");
                drop(stream);
                continue;
            };
            drop(tokio::spawn(async move {
                serve_one_connection(stream, addr, &task_auth, &task_path).await;
                drop(permit);
            }));
        }
    }

    /// Spin up a minimal TCP server that answers ACME HTTP-01 validation
    /// requests until aborted. Multiple concurrent probes from a CA's
    /// multi-perspective validation are served in parallel.
    // NOT cancel-safe: top-level serve helper; binds + accepts indefinitely.
    pub(crate) async fn serve(
        token: &ChallengeToken,
        account_key: &AccountKey,
        port: u16,
    ) -> Result<()> {
        let auth = response_body(token, account_key)?;
        let path = challenge_path(token);
        let listener = bind_or_suggest(port).await?;
        info!("HTTP-01 server listening on 0.0.0.0:{port}");
        run_accept_loop(listener, auth, path).await
    }
}

// ── DNS-01 (RFC 8555 §8.4) ─────────────────────────────────────────────────

pub(crate) mod dns01 {
    use super::{
        AccountKey, ChallengeToken, Digest as _, Engine as _, Sha256, URL_SAFE_NO_PAD,
        key_authorization,
    };
    use crate::outln;
    use crate::types::DnsName;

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
}

// ── DNS-PERSIST-01 (draft-ietf-acme-dns-persist) ────────────────────────────

pub(crate) mod dns_persist01 {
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
}

// ── TLS-ALPN-01 (RFC 8737) ─────────────────────────────────────────────────

pub(crate) mod tlsalpn01 {
    use super::{AccountKey, ChallengeToken, Digest as _, Sha256, key_authorization};
    use crate::outln;

    /// ALPN protocol identifier.
    pub(crate) const ACME_TLS_ALPN_PROTOCOL: &[u8] = b"acme-tls/1";

    /// OID for the `acmeIdentifier` certificate extension (1.3.6.1.5.5.7.1.31).
    pub(crate) const ACME_IDENTIFIER_OID: &[u64] = &[1, 3, 6, 1, 5, 5, 7, 1, 31];

    /// Compute the DER-encoded `acmeIdentifier` extension value.
    ///
    /// This is the SHA-256 hash of the key authorization wrapped in an ASN.1
    /// OCTET STRING (tag 0x04, length 0x20, 32 bytes of hash).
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
}

#[cfg(test)]
mod tests {
    #![expect(
        clippy::missing_errors_doc,
        clippy::missing_panics_doc,
        clippy::panic_in_result_fn,
        reason = "a test fails by panicking and has no published docs"
    )]
    #![expect(clippy::expect_used, reason = "a test fails by panicking")]

    use crate::types::DnsName;
    use core::time::Duration;
    use std::time::Instant;
    use tokio::net::TcpListener;
    use tokio::net::TcpStream;
    use tokio::time::sleep;
    use tokio::time::timeout;

    #[cfg(target_os = "linux")]
    #[test]
    fn challenge_file_is_refused_in_system_locations() -> anyhow::Result<()> {
        use crate::types::ChallengeToken;
        use std::os::unix::fs::symlink;
        // The directory is fine, but `.well-known` leads to a system location.
        let tmp = tempfile::tempdir()?;
        symlink("/proc", tmp.path().join(".well-known"))?;
        let token = ChallengeToken::try_from("token".to_owned())?;
        let file = super::http01::challenge_file_path(tmp.path(), &token);
        let err = super::http01::write_challenge_file_blocking(&file, "x")
            .expect_err("the challenge file must be refused");
        assert!(
            format!("{err:#}").contains("refusing to write to"),
            "{err:#}"
        );
        Ok(())
    }

    #[test]
    fn dns01_record_name_strips_wildcard_prefix() -> anyhow::Result<()> {
        let wildcard = DnsName::parse("*.example.com")?;
        let bare = DnsName::parse("example.com")?;
        assert_eq!(
            super::dns01::record_name(&wildcard)?.as_str(),
            "_acme-challenge.example.com"
        );
        assert_eq!(
            super::dns01::record_name(&bare)?.as_str(),
            "_acme-challenge.example.com"
        );
        Ok(())
    }

    #[test]
    fn dns_persist01_record_name_strips_wildcard_prefix() -> anyhow::Result<()> {
        let wildcard = DnsName::parse("*.example.com")?;
        let bare = DnsName::parse("example.com")?;
        assert_eq!(
            super::dns_persist01::record_name(&wildcard)?.as_str(),
            "_validation-persist.example.com"
        );
        assert_eq!(
            super::dns_persist01::record_name(&bare)?.as_str(),
            "_validation-persist.example.com"
        );
        Ok(())
    }

    #[test]
    fn dns_persist01_txt_value_happy_path() -> anyhow::Result<()> {
        let v = super::dns_persist01::txt_record_value(
            "letsencrypt.org",
            "https://acme.example/acct/123",
            Some("wildcard"),
            Some(1_700_000_000),
        )?;
        assert_eq!(
            v,
            "letsencrypt.org; accounturi=https://acme.example/acct/123; \
             policy=wildcard; persistUntil=1700000000"
        );
        Ok(())
    }

    #[test]
    fn dns_persist01_txt_value_rejects_issuer_injection() {
        let err = super::dns_persist01::txt_record_value(
            "evil.com; rogue=x",
            "https://acme.example/acct/1",
            None,
            None,
        );
        assert!(err.is_err(), "must fail");
    }

    #[test]
    fn dns_persist01_txt_value_rejects_uri_injection() {
        let err = super::dns_persist01::txt_record_value(
            "letsencrypt.org",
            "https://acme.example/acct/1;rogue",
            None,
            None,
        );
        assert!(err.is_err(), "must fail");
    }

    #[test]
    fn dns_persist01_txt_value_rejects_policy_injection() {
        let err = super::dns_persist01::txt_record_value(
            "letsencrypt.org",
            "https://acme.example/acct/1",
            Some("wildcard; rogue=x"),
            None,
        );
        assert!(err.is_err(), "must fail");
    }

    #[test]
    fn dns_persist01_txt_value_lowercases_issuer() -> anyhow::Result<()> {
        let v = super::dns_persist01::txt_record_value(
            "LetsEncrypt.ORG",
            "https://acme.example/acct/1",
            None,
            None,
        )?;
        assert!(v.starts_with("letsencrypt.org; "));
        Ok(())
    }

    #[test]
    fn l7_print_instructions_bounds_and_validates_issuers() {
        let domain = DnsName::parse("example.com").expect("domain");
        let uri = "https://acme.example/acct/1";
        assert!(super::dns_persist01::print_instructions(&domain, &[], uri, None, None).is_err());
        let too_many: Vec<String> = (0_i32..11_i32)
            .map(|i| format!("ca{i}.example.org"))
            .collect();
        assert!(
            super::dns_persist01::print_instructions(&domain, &too_many, uri, None, None).is_err()
        );
        let bad = vec!["ca.example.org".to_owned(), "bad issuer".to_owned()];
        assert!(super::dns_persist01::print_instructions(&domain, &bad, uri, None, None).is_err());
        let ok = vec!["ca.example.org".to_owned()];
        assert!(
            super::dns_persist01::print_instructions(&domain, &ok, uri, None, None).is_ok(),
            "must succeed"
        );
    }

    #[test]
    fn i4_tlsalpn_constants_render_the_documented_values() {
        use super::tlsalpn01::{ACME_IDENTIFIER_OID, ACME_TLS_ALPN_PROTOCOL};

        assert_eq!(
            String::from_utf8_lossy(ACME_TLS_ALPN_PROTOCOL),
            "acme-tls/1",
            "RFC 8737 \u{a7}3 ALPN protocol id"
        );
        let oid = ACME_IDENTIFIER_OID
            .iter()
            .map(u64::to_string)
            .collect::<Vec<_>>()
            .join(".");
        assert_eq!(oid, "1.3.6.1.5.5.7.1.31", "acmeIdentifier extension OID");
    }

    async fn http01_roundtrip(request: &str) -> anyhow::Result<String> {
        use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let addr = listener.local_addr()?;
        let server = tokio::spawn(async move {
            let (stream, peer) = listener.accept().await.expect("accept");
            super::http01::serve_one_connection(
                stream,
                peer,
                "token.thumbprint",
                "/.well-known/acme-challenge/token",
            )
            .await;
        });
        let mut client = TcpStream::connect(addr).await?;
        client.write_all(request.as_bytes()).await?;
        let mut resp = String::new();
        let _: usize = client.read_to_string(&mut resp).await?;
        server.await?;
        Ok(resp)
    }

    const EXPECTED_SECURITY_HEADERS: &[&str] = &[
        "X-Content-Type-Options: nosniff",
        "X-Frame-Options: deny",
        "Content-Security-Policy: default-src 'none'; frame-ancestors 'none'",
        "Referrer-Policy: no-referrer",
        "Permissions-Policy: accelerometer=(), camera=(), geolocation=(), microphone=()",
        "Cross-Origin-Resource-Policy: same-origin",
        "X-Permitted-Cross-Domain-Policies: none",
        "X-DNS-Prefetch-Control: off",
        "Cache-Control: no-store, max-age=0",
    ];

    fn assert_security_headers(resp: &str) {
        for header in EXPECTED_SECURITY_HEADERS {
            assert!(resp.contains(header), "missing {header:?} in: {resp}");
        }
        assert!(
            !resp.contains("Server:"),
            "fingerprint header leaked: {resp}"
        );
        assert!(
            !resp.contains("Strict-Transport-Security"),
            "HSTS is meaningless over plaintext and must not be sent: {resp}"
        );
    }

    #[tokio::test]
    async fn w10_http01_200_response_carries_security_headers() -> anyhow::Result<()> {
        let resp =
            http01_roundtrip("GET /.well-known/acme-challenge/token HTTP/1.1\r\n\r\n").await?;
        assert!(resp.starts_with("HTTP/1.1 200 OK"), "got: {resp}");
        assert_security_headers(&resp);
        assert!(resp.ends_with("token.thumbprint"), "got: {resp}");
        Ok(())
    }

    #[tokio::test]
    async fn w10_http01_404_response_carries_security_headers() -> anyhow::Result<()> {
        let resp = http01_roundtrip("GET /other HTTP/1.1\r\n\r\n").await?;
        assert!(resp.starts_with("HTTP/1.1 404 Not Found"), "got: {resp}");
        assert_security_headers(&resp);
        assert!(
            !resp.contains("token.thumbprint"),
            "key auth leaked on 404: {resp}"
        );
        Ok(())
    }

    // ── W0 / issue #54: request-line framing ────────────────────────────
    //
    // `http01_roundtrip` above writes the whole request in one `write_all`,
    // so on loopback it always lands in a single TCP segment and can never
    // exercise a split read. These tests drive the request as distinct
    // `write` calls, which is the only way to reach the framing path.

    /// Drive `serve_one_connection` over loopback, writing `chunks` as
    /// separate `write` calls so they arrive as distinct reads.
    ///
    /// Write errors propagate deliberately: answering (and shutting down)
    /// before the peer finished sending is the exact defect these tests
    /// guard, and it surfaces to the client as `BrokenPipe`.
    async fn http01_chunked_roundtrip(chunks: &[&str], gap: Duration) -> anyhow::Result<String> {
        use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let addr = listener.local_addr()?;
        let server = tokio::spawn(async move {
            let (stream, peer) = listener.accept().await.expect("accept");
            super::http01::serve_one_connection(
                stream,
                peer,
                "token.thumbprint",
                "/.well-known/acme-challenge/token",
            )
            .await;
        });
        let mut client = TcpStream::connect(addr).await?;
        for chunk in chunks {
            client.write_all(chunk.as_bytes()).await?;
            client.flush().await?;
            if !gap.is_zero() {
                sleep(gap).await;
            }
        }
        let mut resp = String::new();
        let _: usize = client.read_to_string(&mut resp).await?;
        server.await?;
        Ok(resp)
    }

    const VALID_REQUEST: &str = "GET /.well-known/acme-challenge/token HTTP/1.1\r\n\r\n";

    // A request line split across two TCP segments must still be served.
    // Before the framing fix this answered 404 — a single `read()` saw only
    // `GET /.well-kno` and treated that prefix as the complete request,
    // failing an otherwise-valid CA validation probe.
    #[tokio::test]
    async fn w0_serves_request_line_split_across_segments() -> anyhow::Result<()> {
        let resp = http01_chunked_roundtrip(
            &["GET /.well-kno", "wn/acme-challenge/token HTTP/1.1\r\n\r\n"],
            Duration::from_millis(50),
        )
        .await?;
        assert!(
            resp.starts_with("HTTP/1.1 200 OK"),
            "split request line must still be served, got: {resp}"
        );
        assert!(resp.ends_with("token.thumbprint"), "got: {resp}");
        Ok(())
    }

    // The degenerate case of the above: one byte per segment. Before the fix
    // the server answered 404 after the very first byte and called
    // shutdown(), so the client's remaining writes hit a closed socket and
    // failed with BrokenPipe.
    #[tokio::test]
    async fn w0_serves_byte_at_a_time_request() -> anyhow::Result<()> {
        let chunks: Vec<String> = VALID_REQUEST.chars().map(|c| c.to_string()).collect();
        let refs: Vec<&str> = chunks.iter().map(String::as_str).collect();
        let resp = http01_chunked_roundtrip(&refs, Duration::from_millis(1)).await?;
        assert!(
            resp.starts_with("HTTP/1.1 200 OK"),
            "byte-at-a-time request must still be served, got: {resp}"
        );
        assert!(resp.ends_with("token.thumbprint"), "got: {resp}");
        Ok(())
    }

    // Non-regression: headers arriving in a later segment were always fine
    // (the request line was already complete in segment one), and must stay
    // fine — the fix must not start waiting for end-of-headers.
    #[tokio::test]
    async fn w0_still_serves_when_headers_arrive_late() -> anyhow::Result<()> {
        let resp = http01_chunked_roundtrip(
            &[
                "GET /.well-known/acme-challenge/token HTTP/1.1\r\n",
                "Host: example.com\r\n\r\n",
            ],
            Duration::from_millis(50),
        )
        .await?;
        assert!(resp.starts_with("HTTP/1.1 200 OK"), "got: {resp}");
        assert!(resp.ends_with("token.thumbprint"), "got: {resp}");
        Ok(())
    }

    // Only the request line is matched, so a request terminated by a single
    // CRLF with no trailing blank line must be answered promptly rather than
    // stalling until the read deadline. This pins the stop-at-CRLF choice:
    // waiting for end-of-headers (CRLFCRLF) would hang here for 5s.
    #[tokio::test]
    async fn w0_serves_bare_request_line_without_trailing_blank_line() -> anyhow::Result<()> {
        let started = Instant::now();
        let resp = http01_chunked_roundtrip(
            &["GET /.well-known/acme-challenge/token HTTP/1.1\r\n"],
            Duration::ZERO,
        )
        .await?;
        let elapsed = started.elapsed();
        assert!(resp.starts_with("HTTP/1.1 200 OK"), "got: {resp}");
        assert!(
            elapsed < Duration::from_secs(4),
            "bare request line must not stall waiting for end-of-headers, took {elapsed:?}"
        );
        Ok(())
    }

    // An oversized request line must stay bounded by the fixed read buffer
    // and fail closed, never allocating without limit and never serving the
    // key authorization.
    #[tokio::test]
    async fn w0_rejects_oversized_request_line() -> anyhow::Result<()> {
        let huge = "A".repeat(100_000);
        let resp =
            http01_chunked_roundtrip(&[&format!("GET /{huge} HTTP/1.1\r\n\r\n")], Duration::ZERO)
                .await?;
        assert!(resp.starts_with("HTTP/1.1 404 Not Found"), "got: {resp}");
        assert!(
            !resp.contains("token.thumbprint"),
            "key auth leaked to an oversized request: {resp}"
        );
        Ok(())
    }

    // A peer that connects and immediately closes must be answered at once,
    // not held until the read deadline.
    #[tokio::test]
    async fn w0_handles_immediate_eof_without_stalling() -> anyhow::Result<()> {
        use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let addr = listener.local_addr()?;
        let server = tokio::spawn(async move {
            let (stream, peer) = listener.accept().await.expect("accept");
            super::http01::serve_one_connection(
                stream,
                peer,
                "token.thumbprint",
                "/.well-known/acme-challenge/token",
            )
            .await;
        });
        let mut client = TcpStream::connect(addr).await?;
        client.shutdown().await?;
        let started = Instant::now();
        let mut resp = String::new();
        let _: usize = client.read_to_string(&mut resp).await?;
        let elapsed = started.elapsed();
        server.await?;
        assert!(
            !resp.contains("token.thumbprint"),
            "key auth leaked to a peer that sent nothing: {resp}"
        );
        assert!(
            elapsed < Duration::from_secs(4),
            "immediate EOF must not wait for the read deadline, took {elapsed:?}"
        );
        Ok(())
    }

    // THE TRAP GUARD. Reading in a loop is only safe because one deadline
    // wraps the whole loop. The peer here dribbles a byte every 2s without
    // ever terminating the request line. Under the correct whole-loop
    // deadline the server closes at ~5s. Were the deadline moved inside the
    // loop (per-read), every dribbled byte would reset a fresh 5s window and
    // the connection — plus its semaphore permit — would be held forever,
    // which is precisely the slowloris this bound exists to prevent.
    // Deliberately real-time: virtual time (`start_paused`) needs tokio's
    // `test-util` feature and is unreliable mixed with real socket I/O.
    #[tokio::test]
    async fn w0_slowloris_is_bounded_by_the_read_deadline() -> anyhow::Result<()> {
        use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let addr = listener.local_addr()?;
        let server = tokio::spawn(async move {
            let (stream, peer) = listener.accept().await.expect("accept");
            super::http01::serve_one_connection(
                stream,
                peer,
                "token.thumbprint",
                "/.well-known/acme-challenge/token",
            )
            .await;
        });
        let mut client = TcpStream::connect(addr).await?;
        client.write_all(b"GET /.well-kno").await?;
        client.flush().await?;

        let (mut rx, mut tx) = client.into_split();
        let dribbler = tokio::spawn(async move {
            // Interval deliberately under the 5s deadline so a per-read
            // timeout would keep resetting and never fire.
            for _ in 0..10_u8 {
                sleep(Duration::from_secs(2)).await;
                if tx.write_all(b"w").await.is_err() {
                    break;
                }
            }
        });

        let mut resp = String::new();
        let started = Instant::now();
        let read = timeout(Duration::from_secs(20), rx.read_to_string(&mut resp)).await;
        let elapsed = started.elapsed();
        dribbler.abort();

        assert!(
            read.is_ok(),
            "server held a dribbling connection past 20s \u{2014} the read deadline \
             is not bounding the whole loop (moved inside it?)"
        );
        assert!(
            elapsed < Duration::from_secs(15),
            "stalled connection released only after {elapsed:?}; the deadline \
             should bound the entire request-line read"
        );
        assert!(
            !resp.contains("token.thumbprint"),
            "key auth served to an incomplete request: {resp}"
        );
        server.await?;
        Ok(())
    }

    // Semaphore permits must be released after every connection, or the
    // listener wedges once the cap is reached. Drives far more sequential
    // connections than the 256-permit cap through the real accept loop.
    #[tokio::test]
    async fn w0_releases_permits_across_more_connections_than_the_cap() -> anyhow::Result<()> {
        use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let addr = listener.local_addr()?;
        let accept_loop = tokio::spawn(super::http01::run_accept_loop(
            listener,
            "token.thumbprint".to_owned(),
            "/.well-known/acme-challenge/token".to_owned(),
        ));

        let mut served = 0_u32;
        for _ in 0_i32..300_i32 {
            let mut client = TcpStream::connect(addr).await?;
            client.write_all(VALID_REQUEST.as_bytes()).await?;
            let mut resp = String::new();
            let _: usize = client.read_to_string(&mut resp).await?;
            if resp.contains("token.thumbprint") {
                served = served.saturating_add(1);
            }
        }
        accept_loop.abort();
        assert_eq!(
            served, 300,
            "permits leaked: only {served}/300 connections past the 256 cap were served"
        );
        Ok(())
    }
}
