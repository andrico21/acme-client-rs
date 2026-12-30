//! HTTP-01 (RFC 8555 section 8.3).

use super::key_authorization;
use crate::jws::AccountKey;
use crate::path_guard;
use crate::types::ChallengeToken;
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
///
/// # Errors
///
/// Fails if the account key's thumbprint cannot be computed: for an EC key
/// (ES256, ES384, or ES512), when its verifying key's SEC1 point has no x or
/// y coordinate. RSA and Ed25519 thumbprints cannot fail.
pub(crate) fn response_body(token: &ChallengeToken, account_key: &AccountKey) -> Result<String> {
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
///
/// # Errors
///
/// Fails if `file_path` has no parent; on Linux, `path_guard::check_blocking`
/// rejects the path (invalid path, symlink loop, system filesystem, `.ssh`
/// directory, or system location); a directory cannot be created; the file
/// cannot be opened (on Unix, a symlink is refused under `O_NOFOLLOW`); or the
/// write fails.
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
    let mut file = opts.open(file_path).with_context(|| {
        format!(
            "failed to open challenge file {} (refused to follow symlink?)",
            file_path.display()
        )
    })?;
    file.write_all(auth.as_bytes())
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
        Err(error) if error.kind() == ErrorKind::NotFound => {}
        Err(error) => {
            tracing::warn!(
                "failed to clean up challenge file {}: {error}",
                path.display()
            );
        }
    }
}

/// Try to bind a TCP listener on the given port.
///
/// On `AddrInUse`, suggests `--challenge-dir`. On `PermissionDenied`
/// for a privileged port (<1024), suggests root/`CAP_NET_BIND_SERVICE`/
/// reverse-proxy alternatives. Other errors propagate with context.
///
/// # Errors
///
/// Fails on any error binding `0.0.0.0:port`. `AddrInUse` and
/// `PermissionDenied` on a privileged port (<1024) return the tailored
/// messages above; `PermissionDenied` on a port >=1024 and all other errors
/// propagate with context.
// cancel-safe: TCP bind only. Drop releases the listener cleanly.
pub(crate) async fn bind_or_suggest(port: u16) -> Result<TcpListener> {
    match TcpListener::bind(("0.0.0.0", port)).await {
        Ok(listener) => Ok(listener),
        Err(error) if error.kind() == ErrorKind::AddrInUse => {
            bail!(
                "port {port} is already in use (reverse proxy or other server?)\n\
                 \n\
                 Hint: use --challenge-dir <DIR> to write the challenge file\n\
                 to a directory your existing web server already serves, e.g.:\n\
                 \n\
                 acme-client-rs run example.com --challenge-dir /var/www/html"
            );
        }
        Err(error) if error.kind() == ErrorKind::PermissionDenied && port < 1024 => {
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
        Err(error) => {
            Err(error).with_context(|| format!("failed to bind HTTP-01 server on port {port}"))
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
///
/// # Errors
///
/// Returns the I/O error from `TcpStream::read` if reading from the socket
/// fails (for example, the connection is reset).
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
/// the key-authorization body when the path matches, else 404.
///
/// Errors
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
        Ok(Err(error)) => {
            tracing::debug!("HTTP-01: read from {addr} failed: {error}");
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
        Ok(Err(error)) => {
            tracing::debug!("HTTP-01: write to {addr} failed: {error}");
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
/// served concurrently.
///
/// Only returns if `accept` itself fails (a fatal
/// listener error); per-connection errors are logged and swallowed.
///
/// # Errors
///
/// Fails with the I/O error from `listener.accept()`. Every accept error ends
/// the loop, including transient ones such as `ECONNABORTED` or `EMFILE`.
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
///
/// # Errors
///
/// Fails if the key authorization cannot be computed, if binding the port fails
/// (see `bind_or_suggest`), or if the accept loop fails.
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
